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
 * Tarea programada: escaneo nocturno (batch).
 *
 * - Aunque exista autoscan por eventos, siempre puede haber “huecos”:
 *   - autoscan desactivado temporalmente
 *   - errores puntuales
 *   - cargas que no dispararon el evento como esperábamos
 *
 * Esta tarea intenta cubrir esos huecos buscando archivos recientes en `mdl_files`
 * que todavía no tengan un registro en `local_fileanalyzer_scans`.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class scheduled_scan extends \core\task\scheduled_task {

    /** @var int Máximo de archivos a escanear por ejecución del cron. */
    private const BATCH_LIMIT = 200;

    /**
     * @inheritDoc
     */
    public function get_name(): string {
        return get_string('task_scheduled_scan', 'local_fileanalyzer');
    }

    /**
     * @inheritDoc
     */
    public function execute(): void {
        global $DB;

        mtrace('FileAnalyzer: Starting scheduled scan...');

        $scanner = new scanner();
        $engines = $scanner->get_available_engines();

        if (empty($engines)) {
            mtrace('FileAnalyzer: No scan engines available. Aborting.');
            return;
        }

        mtrace('FileAnalyzer: ' . count($engines) . ' engine(s) active.');

        // Buscamos archivos de las últimas 24h que aún no tengan scan asociado.
        $since = time() - 86400;
        $fs = get_file_storage();

        // Consulta: archivos reales (filename != '.') y no vacíos, y que NO existan en scans por contenthash.
        // Nota: el join por contenthash es una forma barata de “deduplicar por contenido”.
        $sql = "SELECT f.id, f.contenthash, f.filename, f.mimetype, f.filesize,
                       f.userid, f.component, f.filearea, f.contextid
                FROM {files} f
                LEFT JOIN {local_fileanalyzer_scans} s ON s.contenthash = f.contenthash
                WHERE f.timecreated > :since
                  AND f.filename != '.'
                  AND f.filesize > 0
                  AND s.id IS NULL
                ORDER BY f.timecreated DESC";

        $params = ['since' => $since];
        $records = $DB->get_records_sql($sql, $params, 0, self::BATCH_LIMIT);

        $scanned = 0;
        $threats = 0;

        foreach ($records as $rec) {
            $file = $fs->get_file_by_id($rec->id);
            if (!$file || $file->get_filesize() === 0) {
                continue;
            }

            // Intentamos inferir courseid desde el contextid (no siempre aplica, por eso es el mejor esfuerzo posible).
            $courseid = null;
            try {
                $context = \context::instance_by_id($rec->contextid, IGNORE_MISSING);
                if ($context) {
                    $coursecontext = $context->get_course_context(false);
                    if ($coursecontext) {
                        $courseid = $coursecontext->instanceid;
                    }
                }
            } catch (\Throwable $e) {
                // Si falla, seguimos: el escaneo no debería depender de esto.
            }

            try {
                $result = $scanner->scan_file($file, $rec->userid, $courseid);
                $scanned++;

                if (in_array($result->status, ['malware', 'suspicious'])) {
                    $threats++;
                    mtrace("  THREAT: {$rec->filename} [{$result->status}] level={$result->threatlevel}");
                }
            } catch (\Throwable $e) {
                mtrace("  ERROR scanning {$rec->filename}: " . $e->getMessage());
            }
        }

        mtrace("FileAnalyzer: Scheduled scan complete. Scanned={$scanned}, Threats={$threats}");
    }
}
