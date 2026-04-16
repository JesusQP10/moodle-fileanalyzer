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

namespace local_fileanalyzer\task;

use local_fileanalyzer\scanner;

/**
 * Tarea ad-hoc: escanear un único archivo “en background”.
 *
 * - Si escanear en el momento de la subida es pesado (latencia),
 *   Moodle permite mandar una tarea ad-hoc para hacerlo después.
 * - Esta tarea espera `custom_data->fileid` (y opcionalmente userid/courseid).
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class adhoc_scan extends \core\task\adhoc_task {

    /**
     * @inheritDoc
     */
    public function execute(): void {
        $data = $this->get_custom_data();

        if (empty($data->fileid)) {
            // Sin fileid no hay nada que hacer.
            mtrace('FileAnalyzer adhoc: No file ID provided.');
            return;
        }

        $fs = get_file_storage();
        $file = $fs->get_file_by_id($data->fileid);

        if (!$file || $file->get_filesize() === 0) {
            mtrace("FileAnalyzer adhoc: File #{$data->fileid} not found or empty.");
            return;
        }

        // Reutilizamos el mismo flujo de escaneo que en eventos (scanner::scan_file()).
        $scanner = new scanner();
        $result = $scanner->scan_file(
            $file,
            $data->userid ?? 0,
            $data->courseid ?? null
        );

        // Log de cron (mtrace) para saber qué pasó sin tener que mirar la BD.
        mtrace("FileAnalyzer adhoc: Scanned {$file->get_filename()} → {$result->status} (level {$result->threatlevel})");
    }
}
