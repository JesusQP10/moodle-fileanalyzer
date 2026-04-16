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
 * Engine por firmas (signature-based).
 *
 * - Aquí buscamos “patrones conocidos” en el contenido del archivo.
 * - Tenemos dos fuentes de firmas:
 *   1) firmas built-in (en el código, `BUILTIN_SIGNATURES`)
 *   2) firmas custom guardadas en BD (`local_fileanalyzer_signatures`)
 *
 * Ventaja: rápido y directo si la firma existe.
 * Desventaja: si el malware es nuevo/ofuscado y no coincide, no lo pillas.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class signature_engine implements scan_engine_interface {

    /**
     * Firmas built-in para amenazas típicas.
     *
     * Nota:
     * - `type=regex`: busca patrones de texto/código (ej. webshells)
     * - `type=hex`: busca “magic bytes” al inicio (ej. MZ, ELF)
     */
    private const BUILTIN_SIGNATURES = [
        // Webshells y backdoors en PHP.
        [
            'name' => 'PHP.WebShell.Generic',
            'pattern' => '/\b(eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\()/i',
            'type' => 'regex',
            'category' => 'webshell',
            'severity' => 4,
        ],
        [
            'name' => 'PHP.WebShell.C99',
            'pattern' => '/c99shell|r57shell|b374k|wso\s+shell/i',
            'type' => 'regex',
            'category' => 'webshell',
            'severity' => 4,
        ],
        [
            'name' => 'PHP.Backdoor.PassThru',
            'pattern' => '/\b(passthru|shell_exec|system|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
            'type' => 'regex',
            'category' => 'backdoor',
            'severity' => 4,
        ],
        [
            'name' => 'PHP.Backdoor.Assert',
            'pattern' => '/assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
            'type' => 'regex',
            'category' => 'backdoor',
            'severity' => 4,
        ],
        [
            'name' => 'PHP.Obfuscation.HexEncoded',
            'pattern' => '/\\\\x[0-9a-f]{2}(\\\\x[0-9a-f]{2}){15,}/i',
            'type' => 'regex',
            'category' => 'generic',
            'severity' => 3,
        ],
        [
            'name' => 'PHP.Obfuscation.ChrConcat',
            'pattern' => '/(chr\s*\(\s*\d+\s*\)\s*\.?\s*){8,}/i',
            'type' => 'regex',
            'category' => 'generic',
            'severity' => 3,
        ],
        [
            'name' => 'PHP.Uploader.Arbitrary',
            'pattern' => '/move_uploaded_file\s*\(.*\$_(GET|POST|REQUEST|COOKIE)/i',
            'type' => 'regex',
            'category' => 'backdoor',
            'severity' => 3,
        ],

        // Malware en JavaScript.
        [
            'name' => 'JS.Malware.DocumentWrite',
            'pattern' => '/document\.write\s*\(\s*(unescape|decodeURIComponent|atob)\s*\(/i',
            'type' => 'regex',
            'category' => 'exploit',
            'severity' => 3,
        ],
        [
            'name' => 'JS.Obfuscation.EvalPacked',
            'pattern' => '/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,/i',
            'type' => 'regex',
            'category' => 'generic',
            'severity' => 3,
        ],

        // Amenazas de macros de Office.
        [
            'name' => 'Office.Macro.AutoOpen',
            'pattern' => '/(Auto_Open|AutoOpen|Document_Open|AutoExec|Workbook_Open)\b/i',
            'type' => 'regex',
            'category' => 'dropper',
            'severity' => 2,
        ],
        [
            'name' => 'Office.Macro.ShellExec',
            'pattern' => '/(Shell|WScript\.Shell|CreateObject\s*\(\s*"WScript)/i',
            'type' => 'regex',
            'category' => 'dropper',
            'severity' => 3,
        ],
        [
            'name' => 'Office.Macro.PowerShell',
            'pattern' => '/powershell\s*[\-\/]+(e|enc|encodedcommand|nop|noprofile|hidden|bypass)/i',
            'type' => 'regex',
            'category' => 'dropper',
            'severity' => 4,
        ],

        // Firmas de ejecutables (magic bytes en representación hex).
        [
            'name' => 'Win.Executable.MZ',
            'pattern' => '/^4d5a/',
            'type' => 'hex',
            'category' => 'generic',
            'severity' => 2,
        ],
        [
            'name' => 'ELF.Executable',
            'pattern' => '/^7f454c46/',
            'type' => 'hex',
            'category' => 'generic',
            'severity' => 2,
        ],

        // Indicadores comunes de ransomware.
        [
            'name' => 'Ransom.Note.Generic',
            'pattern' => '/(your files have been encrypted|pay.*bitcoin|decrypt.*files.*ransom|send.*btc.*wallet)/i',
            'type' => 'regex',
            'category' => 'ransomware',
            'severity' => 4,
        ],

        // Indicadores de cryptominer.
        [
            'name' => 'Miner.CoinHive',
            'pattern' => '/(coinhive|cryptonight|stratum\+tcp|monero\.hashvault|xmr\.pool)/i',
            'type' => 'regex',
            'category' => 'miner',
            'severity' => 3,
        ],

        // Script embebido en SVG.
        [
            'name' => 'SVG.EmbeddedScript',
            'pattern' => '/<svg[^>]*>.*<script[^>]*>/is',
            'type' => 'regex',
            'category' => 'exploit',
            'severity' => 3,
        ],

        // Indicadores de phishing HTML.
        [
            'name' => 'HTML.Phishing.FormAction',
            'pattern' => '/<form[^>]+action\s*=\s*["\']https?:\/\/(?!.*moodle)/i',
            'type' => 'regex',
            'category' => 'phishing',
            'severity' => 2,
        ],

        // Reverse shells en Bash.
        [
            'name' => 'Shell.ReverseShell',
            'pattern' => '/(bash\s+-i\s+>&\s+\/dev\/tcp|nc\s+-e\s+\/bin\/(ba)?sh|python.*socket.*connect.*subprocess|perl.*socket.*INET)/i',
            'type' => 'regex',
            'category' => 'backdoor',
            'severity' => 4,
        ],

        // Patrones de backdoor en Python.
        [
            'name' => 'Python.Backdoor.Socket',
            'pattern' => '/import\s+socket.*subprocess.*Popen/is',
            'type' => 'regex',
            'category' => 'backdoor',
            'severity' => 3,
        ],
    ];

    /**
     * @inheritDoc
     */
    public function get_name(): string {
        return 'signature';
    }

    /**
     * @inheritDoc
     */
    public function is_available(): bool {
        // Este engine no depende de binarios externos: siempre está disponible.
        return true;
    }

    /**
     * @inheritDoc
     */
    public function scan(string $filepath, string $filename, string $mimetype): scan_result {
        $starttime = microtime(true);
        $threats = [];
        $maxseverity = 0;

        // Leemos el archivo en memoria.
        // Compromiso: simple de implementar, pero en archivos enormes puede ser pesado.
        $content = @file_get_contents($filepath);
        if ($content === false) {
            return new scan_result(
                $this->get_name(),
                'error',
                0,
                [],
                microtime(true) - $starttime,
                ['error' => 'Could not read file']
            );
        }

        // Preparamos una cabecera en hex (4KB) para detectar magic bytes.
        $hexhead = bin2hex(substr($content, 0, 4096));

        // 1) Firmas built-in.
        foreach (self::BUILTIN_SIGNATURES as $sig) {
            $matched = false;

            if ($sig['type'] === 'hex') {
                $matched = (bool) preg_match($sig['pattern'], $hexhead);
            } else if ($sig['type'] === 'regex') {
                // Limitamos a 1MB para que regex no se vuelva una tortura en rendimiento.
                $scancontent = substr($content, 0, 1048576);
                $matched = (bool) preg_match($sig['pattern'], $scancontent);
            }

            if ($matched) {
                $threats[] = [
                    'name' => $sig['name'],
                    'category' => $sig['category'],
                    'severity' => $sig['severity'],
                    'source' => 'builtin',
                ];
                $maxseverity = max($maxseverity, $sig['severity']);
            }
        }

        // 2) Firmas custom desde BD.
        $dbthreats = $this->check_database_signatures($content, $hexhead);
        foreach ($dbthreats as $dbthreat) {
            $threats[] = $dbthreat;
            $maxseverity = max($maxseverity, $dbthreat['severity']);
        }

        // Clasificación final por severidad máxima encontrada:
        // - sin match => clean
        // - severidad >= 3 => malware
        // - si no => suspicious (hay “algo raro”, pero no tan crítico)
        if (empty($threats)) {
            $status = 'clean';
        } else if ($maxseverity >= 3) {
            $status = 'malware';
        } else {
            $status = 'suspicious';
        }

        $duration = microtime(true) - $starttime;

        return new scan_result(
            $this->get_name(),
            $status,
            $maxseverity,
            $threats,
            $duration,
            [
                // Metadatos útiles para auditoría/explicación en prácticas:
                // cuántas firmas se revisaron y cuánto contenido (máximo) se llegó a revisar por regex.
                'signatures_checked' => count(self::BUILTIN_SIGNATURES) + $this->get_db_signature_count(),
                'file_size_scanned' => min(strlen($content), 1048576),
            ]
        );
    }

    /**
     * Busca coincidencias contra firmas custom (BD).
     *
     * - `hex`: se hace búsqueda en cabecera hex (rápido).
     * - `regex`: se aplica al primer 1MB (por rendimiento).
     */
    private function check_database_signatures(string $content, string $hexhead): array {
        global $DB;

        $threats = [];
        // Solo firmas activas.
        $signatures = $DB->get_records('local_fileanalyzer_signatures', ['enabled' => 1]);

        foreach ($signatures as $sig) {
            $matched = false;

            switch ($sig->pattern_type) {
                case 'hex':
                    $matched = (stripos($hexhead, $sig->pattern) !== false);
                    break;

                case 'regex':
                    $scancontent = substr($content, 0, 1048576);
                    // El @ evita avisos si alguien guarda una regex rota en BD.
                    // Aun así, la UI intenta validar regex al crearla.
                    $matched = (bool) @preg_match($sig->pattern, $scancontent);
                    break;
            }

            if ($matched) {
                $threats[] = [
                    'name' => $sig->name,
                    'category' => $sig->category,
                    'severity' => (int) $sig->severity,
                    'source' => 'database',
                    'signature_id' => $sig->id,
                ];
            }
        }

        return $threats;
    }

    /**
     * Cuenta firmas activas en BD (solo para metadata/estadística).
     */
    private function get_db_signature_count(): int {
        global $DB;
        return $DB->count_records('local_fileanalyzer_signatures', ['enabled' => 1]);
    }
}
