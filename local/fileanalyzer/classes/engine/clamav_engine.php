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
 * Engine ClamAV (integración con antivirus del sistema).
 *
 * - Aquí NO reinventamos el antivirus.
 * - Simplemente llamamos al binario de ClamAV (normalmente `clamscan`) y le pasamos el fichero.
 *
 * Ventaja: detección “real” con base de firmas actualizable del sistema.
 * Desventaja: dependes de que ClamAV esté instalado y con permisos correctos.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class clamav_engine implements scan_engine_interface {

    /**
     * @inheritDoc
     */
    public function get_name(): string {
        return 'clamav';
    }

    /**
     * @inheritDoc
     */
    public function is_available(): bool {
        if (!get_config('local_fileanalyzer', 'clamav_enabled')) {
            return false;
        }
        $path = get_config('local_fileanalyzer', 'clamav_path');
        // `is_executable` evita intentar ejecutar algo inexistente o sin permisos.
        return !empty($path) && is_executable($path);
    }

    /**
     * @inheritDoc
     */
    public function scan(string $filepath, string $filename, string $mimetype): scan_result {
        $starttime = microtime(true);

        $clampath = get_config('local_fileanalyzer', 'clamav_path');
        if (empty($clampath) || !is_executable($clampath)) {
            return new scan_result(
                $this->get_name(),
                'error',
                0,
                [],
                microtime(true) - $starttime,
                ['error' => 'ClamAV binary not found or not executable']
            );
        }

        // Construimos el comando.
        // - `--no-summary` deja el output más limpio (más fácil de parsear).
        // - `escapeshell*` reduce riesgo de inyección si la ruta tiene espacios o caracteres raros.
        $cmd = escapeshellcmd($clampath) . ' --no-summary ' . escapeshellarg($filepath);

        $output = [];
        $returncode = 0;
        exec($cmd . ' 2>&1', $output, $returncode);

        $outputstr = implode("\n", $output);
        $duration = microtime(true) - $starttime;

        // Códigos de salida de ClamAV:
        // - 0 => limpio
        // - 1 => detectado
        // - 2 => error
        switch ($returncode) {
            case 0:
                return new scan_result(
                    $this->get_name(),
                    'clean',
                    0,
                    [],
                    $duration,
                    ['clamav_output' => $outputstr]
                );

            case 1:
                // Intentamos extraer el nombre de la amenaza del output.
                $threatname = 'Unknown';
                if (preg_match('/:\s*(.+?)\s+FOUND$/m', $outputstr, $matches)) {
                    $threatname = trim($matches[1]);
                }

                return new scan_result(
                    $this->get_name(),
                    'malware',
                    4,
                    [
                        [
                            'name' => "ClamAV.{$threatname}",
                            'category' => $this->categorize_clamav_threat($threatname),
                            'severity' => 4,
                            'source' => 'clamav',
                            'detail' => $outputstr,
                        ],
                    ],
                    $duration,
                    ['clamav_output' => $outputstr, 'clamav_threat' => $threatname]
                );

            default:
                return new scan_result(
                    $this->get_name(),
                    'error',
                    0,
                    [],
                    $duration,
                    ['error' => "ClamAV returned code {$returncode}", 'output' => $outputstr]
                );
        }
    }

    /**
     * Mapea nombres de ClamAV a la taxonomía del plugin.
     *
     * Esto no es “ciencia exacta”: es un heurístico por texto para agrupar.
     */
    private function categorize_clamav_threat(string $threatname): string {
        $name = strtolower($threatname);

        if (strpos($name, 'trojan') !== false) {
            return 'trojan';
        }
        if (strpos($name, 'worm') !== false) {
            return 'worm';
        }
        if (strpos($name, 'ransom') !== false) {
            return 'ransomware';
        }
        if (strpos($name, 'backdoor') !== false) {
            return 'backdoor';
        }
        if (strpos($name, 'exploit') !== false) {
            return 'exploit';
        }
        if (strpos($name, 'phish') !== false) {
            return 'phishing';
        }
        if (strpos($name, 'miner') !== false || strpos($name, 'coinminer') !== false) {
            return 'miner';
        }
        if (strpos($name, 'dropper') !== false) {
            return 'dropper';
        }
        if (strpos($name, 'webshell') !== false || strpos($name, 'shell') !== false) {
            return 'webshell';
        }

        return 'generic';
    }
}
