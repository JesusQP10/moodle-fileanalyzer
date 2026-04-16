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

/**
 * Tarea programada: limpieza de cuarentena (retención).
 *
 * - La cuarentena guarda “registros” de elementos cuarentenados.
 * - Para no acumular basura para siempre, se borran entradas viejas según `quarantine_days`.
 *
 * Ojo: aquí solo se borran filas de `local_fileanalyzer_quarantine`.
 * (No toca `local_fileanalyzer_scans`.)
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class cleanup_quarantine extends \core\task\scheduled_task {

    /**
     * @inheritDoc
     */
    public function get_name(): string {
        return get_string('task_cleanup_quarantine', 'local_fileanalyzer');
    }

    /**
     * @inheritDoc
     */
    public function execute(): void {
        global $DB;

        $days = (int) get_config('local_fileanalyzer', 'quarantine_days');
        if ($days <= 0) {
            // 0 (o negativo) = desactivado.
            mtrace('FileAnalyzer: Quarantine cleanup disabled (retention = 0).');
            return;
        }

        $threshold = time() - ($days * 86400);

        mtrace("FileAnalyzer: Cleaning quarantine entries older than {$days} days...");

        $expired = $DB->get_records_select(
            'local_fileanalyzer_quarantine',
            'released = 0 AND timecreated < :threshold',
            ['threshold' => $threshold]
        );

        $deleted = 0;
        foreach ($expired as $q) {
            // Solo borramos “no liberadas” y antiguas. Es una política simple de retención.
            $DB->delete_records('local_fileanalyzer_quarantine', ['id' => $q->id]);
            $deleted++;
        }

        mtrace("FileAnalyzer: Quarantine cleanup complete. Removed {$deleted} expired entries.");
    }
}
