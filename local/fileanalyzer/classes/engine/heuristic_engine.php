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
 * Engine heurístico (por “señales” y puntaje).
 *
 * - Este engine NO depende de firmas exactas.
 * - Busca “cosas raras” (mismatch extensión/MIME, doble extensión, ofuscación, strings peligrosas, etc.)
 * - Suma un score y según umbrales clasifica:
 *   - >= 70 => malware
 *   - >= 30 => suspicious
 *
 * Trade-off (compromiso):
 * - Detecta cosas nuevas/ofuscadas mejor que firmas.
 * - Pero puede dar falsos positivos si el archivo es raro pero legítimo.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class heuristic_engine implements scan_engine_interface {

    /** @var int Score threshold for suspicious classification. */
    private const THRESHOLD_SUSPICIOUS = 30;

    /** @var int Score threshold for malware classification. */
    private const THRESHOLD_MALWARE = 70;

    /**
     * @inheritDoc
     */
    public function get_name(): string {
        return 'heuristic';
    }

    /**
     * @inheritDoc
     */
    public function is_available(): bool {
        return (bool) get_config('local_fileanalyzer', 'heuristic_enabled');
    }

    /**
     * @inheritDoc
     */
    public function scan(string $filepath, string $filename, string $mimetype): scan_result {
        $starttime = microtime(true);
        $threats = [];
        $score = 0;
        $details = [];

        $content = @file_get_contents($filepath);
        if ($content === false) {
            return new scan_result($this->get_name(), 'error', 0, [], microtime(true) - $starttime);
        }

        $filesize = strlen($content);
        $extension = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

        // -------------------------------------------------------
        // 1) Extensión vs MIME (inconsistencias).
        // Ejemplo típico: "foto.jpg" pero magic bytes parecen "MZ" (exe) o "PK" (zip).
        // -------------------------------------------------------
        $mismatch = $this->check_extension_mismatch($extension, $mimetype, $content);
        if ($mismatch['suspicious']) {
            $score += $mismatch['score'];
            $details[] = $mismatch['detail'];
            if ($mismatch['score'] >= 20) {
                $threats[] = [
                    'name' => 'Heuristic.ExtensionMismatch',
                    'category' => 'generic',
                    'severity' => 2,
                    'source' => 'heuristic',
                    'detail' => $mismatch['detail'],
                ];
            }
        }

        // -------------------------------------------------------
        // 2) Doble extensión “trampa”.
        // Ejemplo: document.pdf.exe (intenta engañar visualmente).
        // -------------------------------------------------------
        if (preg_match('/\.(pdf|doc|docx|xls|xlsx|jpg|png|gif)\.(exe|bat|cmd|scr|com|pif|vbs|js|ps1|msi)$/i', $filename)) {
            $score += 40;
            $threats[] = [
                'name' => 'Heuristic.DoubleExtension',
                'category' => 'generic',
                'severity' => 3,
                'source' => 'heuristic',
                'detail' => "Double extension detected: {$filename}",
            ];
        }

        // -------------------------------------------------------
        // 3) Ofuscación “a ojo”.
        // - muchos bloques base64
        // - concatenación excesiva
        // - líneas absurdamente largas
        // -------------------------------------------------------
        $obfuscation = $this->check_obfuscation($content, $extension);
        $score += $obfuscation['score'];
        foreach ($obfuscation['threats'] as $t) {
            $threats[] = $t;
        }

        // -------------------------------------------------------
        // 4) Strings sospechosas.
        // - red
        // - escritura a disco con input del usuario
        // - supresión de errores
        // - preg_replace /e (legacy muy peligroso)
        // -------------------------------------------------------
        $strings = $this->check_suspicious_strings($content);
        $score += $strings['score'];
        foreach ($strings['threats'] as $t) {
            $threats[] = $t;
        }

        // -------------------------------------------------------
        // 5) Archivo comprimido con ejecutables dentro o path traversal.
        // Esto es típico de droppers o zips “malos”.
        // -------------------------------------------------------
        if (in_array($extension, ['zip', 'rar', '7z', 'tar', 'gz'])) {
            $archivecheck = $this->check_archive_contents($filepath, $extension);
            $score += $archivecheck['score'];
            foreach ($archivecheck['threats'] as $t) {
                $threats[] = $t;
            }
        }

        // -------------------------------------------------------
        // 6) Null byte injection en el nombre.
        // Técnica vieja para engañar parsers o cortar el nombre real.
        // -------------------------------------------------------
        if (strpos($filename, "\x00") !== false || strpos($filename, '%00') !== false) {
            $score += 50;
            $threats[] = [
                'name' => 'Heuristic.NullByteInjection',
                'category' => 'exploit',
                'severity' => 4,
                'source' => 'heuristic',
            ];
        }

        // -------------------------------------------------------
        // 7) Scripts casi vacíos.
        // No siempre es malo, pero suma un poco si la extensión es peligrosa.
        // -------------------------------------------------------
        if ($filesize < 10 && in_array($extension, ['php', 'js', 'py', 'sh', 'bat', 'ps1'])) {
            $score += 10;
            $details[] = "Near-empty script file ({$filesize} bytes)";
        }

        // -------------------------------------------------------
        // Resultado final según umbrales.
        // `threatlevel` intenta reflejar severidad: si suspicious, al menos 2.
        // -------------------------------------------------------
        if ($score >= self::THRESHOLD_MALWARE) {
            $status = 'malware';
            $threatlevel = 4;
        } else if ($score >= self::THRESHOLD_SUSPICIOUS) {
            $status = 'suspicious';
            $threatlevel = max(2, $this->max_threat_severity($threats));
        } else {
            $status = 'clean';
            $threatlevel = 0;
        }

        return new scan_result(
            $this->get_name(),
            $status,
            $threatlevel,
            $threats,
            microtime(true) - $starttime,
            [
                'heuristic_score' => $score,
                'details' => $details,
                'thresholds' => [
                    'suspicious' => self::THRESHOLD_SUSPICIOUS,
                    'malware' => self::THRESHOLD_MALWARE,
                ],
            ]
        );
    }

    /**
     * Check de mismatch extensión vs MIME + un mini check de magic bytes.
     *
     * Esto ayuda a detectar “archivo disfrazado”.
     */
    private function check_extension_mismatch(string $ext, string $mime, string $content): array {
        $expected = [
            'pdf' => ['application/pdf'],
            'doc' => ['application/msword'],
            'docx' => ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
            'xls' => ['application/vnd.ms-excel'],
            'xlsx' => ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
            'jpg' => ['image/jpeg'],
            'jpeg' => ['image/jpeg'],
            'png' => ['image/png'],
            'gif' => ['image/gif'],
            'zip' => ['application/zip', 'application/x-zip-compressed'],
        ];

        if (isset($expected[$ext]) && !empty($mime)) {
            if (!in_array($mime, $expected[$ext])) {
                // Si hay mismatch, miramos magic bytes para cazar cosas “muy claras”.
                $magic = substr($content, 0, 4);
                $hexmagic = bin2hex($magic);

                // Si parece imagen pero empieza por MZ (exe) o PK (zip), sube mucho el score.
                if (in_array($ext, ['jpg', 'png', 'gif']) && in_array($hexmagic, ['4d5a9000', '504b0304'])) {
                    return [
                        'suspicious' => true,
                        'score' => 35,
                        'detail' => "Extension .{$ext} but magic bytes indicate executable/archive",
                    ];
                }

                return [
                    'suspicious' => true,
                    'score' => 15,
                    'detail' => "Extension .{$ext} but MIME is {$mime}",
                ];
            }
        }

        return ['suspicious' => false, 'score' => 0, 'detail' => ''];
    }

    /**
     * Detecta ofuscación “probable” en el contenido.
     *
     * Importante: esto NO significa malware seguro; solo suma señales.
     */
    private function check_obfuscation(string $content, string $ext): array {
        $score = 0;
        $threats = [];
        $check = substr($content, 0, 524288); // First 512KB.

        // Densidad de base64: muchos segmentos largos suelen indicar payload embebido.
        $b64matches = 0;
        preg_match_all('/[A-Za-z0-9+\/]{60,}={0,2}/', $check, $matches);
        $b64matches = count($matches[0] ?? []);

        if ($b64matches > 5 && in_array($ext, ['php', 'js', 'html', 'htm', 'svg'])) {
            $score += min(25, $b64matches * 3);
            $threats[] = [
                'name' => 'Heuristic.HighBase64Density',
                'category' => 'generic',
                'severity' => 2,
                'source' => 'heuristic',
                'detail' => "{$b64matches} base64 segments found",
            ];
        }

        // Concatenación excesiva: común en JS/PHP ofuscado.
        $concatcount = substr_count($check, '".') + substr_count($check, "'.") + substr_count($check, '.=');
        if ($concatcount > 50 && in_array($ext, ['php', 'js'])) {
            $score += 15;
            $threats[] = [
                'name' => 'Heuristic.ExcessiveConcatenation',
                'category' => 'generic',
                'severity' => 2,
                'source' => 'heuristic',
            ];
        }

        // Líneas muy largas: típico de código minificado/ofuscado (no siempre malo).
        $lines = explode("\n", $check);
        foreach ($lines as $line) {
            if (strlen($line) > 10000 && in_array($ext, ['php', 'js', 'html'])) {
                $score += 10;
                $threats[] = [
                    'name' => 'Heuristic.VeryLongLine',
                    'category' => 'generic',
                    'severity' => 1,
                    'source' => 'heuristic',
                ];
                break;
            }
        }

        return ['score' => $score, 'threats' => $threats];
    }

    /**
     * Busca patrones peligrosos (strings/funciones).
     *
     * Nota: son “indicios”, no pruebas definitivas.
     */
    private function check_suspicious_strings(string $content): array {
        $score = 0;
        $threats = [];
        $check = substr($content, 0, 524288);

        $patterns = [
            'network' => [
                'pattern' => '/(fsockopen|curl_exec|file_get_contents\s*\(\s*["\']https?:)/i',
                'score' => 10,
                'name' => 'Heuristic.NetworkAccess',
                'severity' => 2,
            ],
            'file_manipulation' => [
                'pattern' => '/(file_put_contents|fwrite|fputs)\s*\(.*\$_(GET|POST|REQUEST)/i',
                'score' => 25,
                'name' => 'Heuristic.ArbitraryFileWrite',
                'severity' => 3,
            ],
            'disable_errors' => [
                'pattern' => '/(error_reporting\s*\(\s*0\s*\)|@ini_set\s*\(\s*["\']display_errors["\'])/i',
                'score' => 10,
                'name' => 'Heuristic.ErrorSuppression',
                'severity' => 1,
            ],
            'preg_replace_eval' => [
                'pattern' => '/preg_replace\s*\(\s*["\'].*\/e["\']/i',
                'score' => 30,
                'name' => 'Heuristic.PregReplaceEval',
                'severity' => 4,
            ],
        ];

        foreach ($patterns as $p) {
            if (preg_match($p['pattern'], $check)) {
                $score += $p['score'];
                $threats[] = [
                    'name' => $p['name'],
                    'category' => 'generic',
                    'severity' => $p['severity'],
                    'source' => 'heuristic',
                ];
            }
        }

        return ['score' => $score, 'threats' => $threats];
    }

    /**
     * Revisa contenido de ZIP (si existe ZipArchive).
     *
     * Detecta:
     * - ejecutables dentro
     * - path traversal ("../") en nombres internos
     */
    private function check_archive_contents(string $filepath, string $ext): array {
        $score = 0;
        $threats = [];

        if ($ext === 'zip' && class_exists('\ZipArchive')) {
            $zip = new \ZipArchive();
            if ($zip->open($filepath) === true) {
                $dangerousexts = ['exe', 'bat', 'cmd', 'scr', 'com', 'pif', 'vbs', 'js', 'ps1', 'msi', 'dll', 'php'];
                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $entry = $zip->getNameIndex($i);
                    $entryext = strtolower(pathinfo($entry, PATHINFO_EXTENSION));
                    if (in_array($entryext, $dangerousexts)) {
                        $score += 20;
                        $threats[] = [
                            'name' => 'Heuristic.ArchiveContainsExecutable',
                            'category' => 'dropper',
                            'severity' => 3,
                            'source' => 'heuristic',
                            'detail' => "Archive contains: {$entry}",
                        ];
                    }
                    // Path traversal en nombres internos (si luego se extrae, puede sobrescribir rutas).
                    if (strpos($entry, '../') !== false || strpos($entry, '..\\') !== false) {
                        $score += 30;
                        $threats[] = [
                            'name' => 'Heuristic.ArchivePathTraversal',
                            'category' => 'exploit',
                            'severity' => 4,
                            'source' => 'heuristic',
                            'detail' => "Path traversal in archive entry: {$entry}",
                        ];
                    }
                }
                $zip->close();
            }
        }

        return ['score' => $score, 'threats' => $threats];
    }

    /**
     * Devuelve la severidad máxima entre amenazas (para ajustar threatlevel).
     */
    private function max_threat_severity(array $threats): int {
        $max = 0;
        foreach ($threats as $t) {
            $max = max($max, $t['severity'] ?? 0);
        }
        return $max;
    }
}
