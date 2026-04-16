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

/**
 * Script CLI para escanear un archivo por ruta.
 *
 * - Este script es SAFE: NO ejecuta el archivo.
 * - Solo lee bytes y pasa el contenido por los engines configurados.
 * - Puede usar engines externos (ClamAV / VirusTotal) si están habilitados.
 *
 * Usage:
 *   php local/fileanalyzer/cli/scan_path.php --path="/absolute/file/path" --filename="name.ext" --mimetype="text/plain" --userid=2 --courseid=0
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

define('CLI_SCRIPT', true);

require(__DIR__ . '/../../../config.php');
require_once($CFG->libdir . '/clilib.php');

use local_fileanalyzer\scanner;

[$options, $unrecognized] = cli_get_params(
    [
        'help' => false,
        'path' => null,
        'filename' => null,
        'mimetype' => 'application/octet-stream',
        'userid' => 0,
        'courseid' => 0,
    ],
    [
        'h' => 'help',
    ]
);

if (!empty($unrecognized)) {
    $unrecognized = implode("\n  ", $unrecognized);
    cli_error("Unrecognized options:\n  {$unrecognized}");
}

if ($options['help'] || empty($options['path'])) {
    // Ayuda de uso: si falta --path o piden help, salimos con 0.
    $help = <<<EOF
Scan a file by path with local_fileanalyzer (SAFE).

Options:
  --path=PATH         Absolute file path (required)
  --filename=NAME     Filename to report (optional; defaults to basename(path))
  --mimetype=MIME     MIME type string (optional; default: application/octet-stream)
  --userid=ID         Uploader user id to attribute (optional; default: 0)
  --courseid=ID       Course id to attribute (optional; default: 0)
  -h, --help          Print this help

Examples:
  php local/fileanalyzer/cli/scan_path.php --path="/tmp/sample.txt" --mimetype="text/plain"
  php local/fileanalyzer/cli/scan_path.php --path="/tmp/sample.php" --filename="sample.php" --userid=2 --courseid=5
EOF;

    echo $help . PHP_EOL;
    exit(0);
}

$path = (string) $options['path'];
if (!is_file($path)) {
    cli_error("File not found: {$path}");
}
if (!is_readable($path)) {
    cli_error("File not readable: {$path}");
}

$filename = !empty($options['filename']) ? (string) $options['filename'] : basename($path);
$mimetype = (string) $options['mimetype'];
$userid = (int) $options['userid'];
$courseid = (int) $options['courseid'];
$courseid = $courseid > 0 ? $courseid : null;

mtrace("FileAnalyzer CLI scan: {$path}");

// Reutiliza el mismo orquestador que el plugin (scanner).
$scanner = new scanner();
$record = $scanner->scan_file_path($path, $filename, $mimetype, $userid, $courseid);

mtrace("Result: status={$record->status} threatlevel={$record->threatlevel} scanid={$record->id}");

$threats = json_decode($record->threats_found ?? '[]', true) ?: [];
if (!empty($threats)) {
    mtrace('Threats:');
    foreach ($threats as $t) {
        // Imprimimos una línea por amenaza para facilitar lectura.
        $name = $t['name'] ?? '?';
        $cat = $t['category'] ?? 'generic';
        $sev = $t['severity'] ?? 0;
        $src = $t['source'] ?? '?';
        $detail = $t['detail'] ?? '';
        $suffix = $detail !== '' ? " ({$detail})" : '';
        mtrace("  - {$name} [{$cat}] sev={$sev} src={$src}{$suffix}");
    }
} else {
    mtrace('Threats: none');
}

exit(0);

