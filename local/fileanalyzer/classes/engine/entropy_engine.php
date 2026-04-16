<?php
// Este archivo es parte de Moodle - http://moodle.org/
//
// Moodle es software libre: puedes redistribuirlo y/o modificarlo
// bajo los términos de la Licencia Pública General GNU (GPL) tal como la publica
// la Free Software Foundation, ya sea la versión 3 de la licencia, o
// (a tu elección) cualquier versión posterior.
//
// Moodle se distribuye con la esperanza de que sea útil,
// pero SIN NINGUNA GARANTÍA; ni siquiera la garantía implícita de
// COMERCIABILIDAD o IDONEIDAD PARA UN PROPÓSITO PARTICULAR. Consulta la
// Licencia Pública General GNU (GPL) para más detalles.
//
// Deberías haber recibido una copia de la Licencia Pública General GNU (GPL)
// junto con Moodle. Si no, consulta <http://www.gnu.org/licenses/>.

namespace local_fileanalyzer\engine;

use local_fileanalyzer\scan_result;

/**
 * Engine de entropía (Shannon).
 *
 * - La entropía mide “qué tan aleatorio” es el contenido.
 * - Texto/código normal suele tener entropía moderada (~4 a 5 bits/byte).
 * - Contenido comprimido/cifrado suele ser muy aleatorio (~7.5 a 8).
 *
 * ¿Por qué sirve?
 * - Si un archivo “script” (php/js/ps1/...) tiene entropía MUY alta,
 *   puede indicar payload empaquetado/ofuscado.
 *
 * Importante:
 * - En formatos como zip/jpg/pdf es normal tener entropía alta, por eso se “skipa”.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class entropy_engine implements scan_engine_interface {

    /** @var float Entropy threshold for script files to be flagged as suspicious. */
    private const SCRIPT_ENTROPY_SUSPICIOUS = 6.0;

    /** @var float Entropy threshold for script files to be flagged as likely packed. */
    private const SCRIPT_ENTROPY_PACKED = 7.2;

    /** @var array Extensions where high entropy is normal (compressed/binary formats). */
    private const HIGH_ENTROPY_NORMAL = [
        'zip', 'rar', '7z', 'gz', 'bz2', 'xz',
        'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp',
        'mp3', 'mp4', 'avi', 'mkv', 'flac', 'ogg',
        'pdf', 'docx', 'xlsx', 'pptx',
        'woff', 'woff2', 'ttf', 'otf',
        'exe', 'dll', 'so',
    ];

    /** @var array Extensions where high entropy is suspicious. */
    private const SCRIPT_EXTENSIONS = [
        'php', 'phtml', 'php3', 'php4', 'php5', 'php7',
        'js', 'jsx', 'ts',
        'py', 'pl', 'rb',
        'sh', 'bash', 'bat', 'cmd', 'ps1',
        'html', 'htm', 'svg',
        'css',
        'sql',
        'xml', 'json',
        'vbs', 'vbe', 'wsf',
        'asp', 'aspx',
        'jsp',
        'cgi',
    ];

    /**
     * @inheritDoc
     */
    public function get_name(): string {
        return 'entropy';
    }

    /**
     * @inheritDoc
     */
    public function is_available(): bool {
        return (bool) get_config('local_fileanalyzer', 'entropy_enabled');
    }

    /**
     * @inheritDoc
     */
    public function scan(string $filepath, string $filename, string $mimetype): scan_result {
        $starttime = microtime(true);
        $threats = [];

        $content = @file_get_contents($filepath);
        if ($content === false || strlen($content) === 0) {
            return new scan_result($this->get_name(), 'clean', 0, [], microtime(true) - $starttime);
        }

        $extension = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

        // 1) No analizamos entropía en formatos donde “lo normal” ya es alta (comprimidos/binarios).
        if (in_array($extension, self::HIGH_ENTROPY_NORMAL)) {
            return new scan_result(
                $this->get_name(),
                'clean',
                0,
                [],
                microtime(true) - $starttime,
                ['skipped' => true, 'reason' => 'High entropy expected for this format']
            );
        }

        // 2) Entropía global del archivo completo.
        $globalentropy = $this->calculate_entropy($content);

        // 3) Entropía por trozos (chunks) para detectar blobs embebidos.
        // Idea: aunque la entropía global no sea altísima, puede haber un “trozo” cifrado dentro.
        $chunksize = 4096;
        $highentropychunks = 0;
        $totalchunks = 0;
        $maxchunkentropy = 0.0;

        for ($offset = 0; $offset < strlen($content); $offset += $chunksize) {
            $chunk = substr($content, $offset, $chunksize);
            if (strlen($chunk) < 256) {
                continue; // Too small for meaningful entropy.
            }
            $totalchunks++;
            $chunkentropy = $this->calculate_entropy($chunk);
            $maxchunkentropy = max($maxchunkentropy, $chunkentropy);

            if ($chunkentropy > self::SCRIPT_ENTROPY_SUSPICIOUS) {
                $highentropychunks++;
            }
        }

        $highentropyratio = $totalchunks > 0 ? $highentropychunks / $totalchunks : 0;

        // 4) Solo consideramos sospechoso si el archivo es “script”.
        // En binarios/documentos hay demasiados falsos positivos con esta técnica.
        $isscript = in_array($extension, self::SCRIPT_EXTENSIONS);
        $status = 'clean';
        $threatlevel = 0;

        if ($isscript) {
            if ($globalentropy >= self::SCRIPT_ENTROPY_PACKED) {
                $status = 'malware';
                $threatlevel = 3;
                $threats[] = [
                    'name' => 'Entropy.PackedPayload',
                    'category' => 'generic',
                    'severity' => 3,
                    'source' => 'entropy',
                    'detail' => sprintf(
                        'Global entropy %.2f bits/byte indicates packed/encrypted content in a %s file',
                        $globalentropy,
                        $extension
                    ),
                ];
            } else if ($globalentropy >= self::SCRIPT_ENTROPY_SUSPICIOUS) {
                $status = 'suspicious';
                $threatlevel = 2;
                $threats[] = [
                    'name' => 'Entropy.SuspiciouslyHigh',
                    'category' => 'generic',
                    'severity' => 2,
                    'source' => 'entropy',
                    'detail' => sprintf(
                        'Entropy %.2f bits/byte is unusually high for a %s file',
                        $globalentropy,
                        $extension
                    ),
                ];
            }

            // 5) Blobs embebidos: ratio de chunks de alta entropía.
            // Regla heurística: si una parte importante del archivo es “muy aleatoria”
            // pero no TODO el archivo, puede ser un blob incrustado.
            if ($highentropyratio > 0.3 && $highentropyratio < 0.9 && $totalchunks > 3) {
                $existing = !empty($threats);
                if (!$existing) {
                    $status = 'suspicious';
                    $threatlevel = max($threatlevel, 2);
                }
                $threats[] = [
                    'name' => 'Entropy.EmbeddedBlob',
                    'category' => 'generic',
                    'severity' => 2,
                    'source' => 'entropy',
                    'detail' => sprintf(
                        '%.0f%% of file chunks have high entropy (possible embedded encrypted/packed data)',
                        $highentropyratio * 100
                    ),
                ];
            }
        }

        return new scan_result(
            $this->get_name(),
            $status,
            $threatlevel,
            $threats,
            microtime(true) - $starttime,
            [
                'global_entropy' => round($globalentropy, 4),
                'max_chunk_entropy' => round($maxchunkentropy, 4),
                'high_entropy_ratio' => round($highentropyratio, 4),
                'total_chunks' => $totalchunks,
                'is_script' => $isscript,
            ]
        );
    }

    /**
     * Calcula entropía de Shannon de una cadena de bytes.
     *
     * Resultado aproximado:
     * - 0.0 => todo igual (muy poco aleatorio)
     * - 8.0 => distribución uniforme (muy aleatorio)
     */
    private function calculate_entropy(string $data): float {
        $length = strlen($data);
        if ($length === 0) {
            return 0.0;
        }

        // Contamos frecuencia de cada byte (0..255).
        $frequencies = array_fill(0, 256, 0);
        for ($i = 0; $i < $length; $i++) {
            $frequencies[ord($data[$i])]++;
        }

        $entropy = 0.0;
        foreach ($frequencies as $count) {
            if ($count > 0) {
                $probability = $count / $length;
                $entropy -= $probability * log($probability, 2);
            }
        }

        return $entropy;
    }
}
