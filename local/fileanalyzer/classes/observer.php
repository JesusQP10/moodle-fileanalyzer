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

namespace local_fileanalyzer;

/**
 * Observadores de eventos (event observers) de Moodle.
 *
 * - Moodle “avisa” con eventos cuando alguien sube un archivo.
 * - Este archivo se engancha a esos eventos y dispara el escaneo.
 *
 * Importante:
 * - Todo se puede apagar con `autoscan` (config).
 * - Cualquier error se manda a `debugging()` para no romper la subida del usuario.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class observer {

    /**
     * Evento: `draft_file_added`.
     *
     * ¿Qué significa “draft”?
     * - Moodle usa un área temporal `user/draft/<itemid>` cuando estás subiendo/adjuntando algo
     *   pero todavía no se ha “guardado” definitivamente en la actividad.
     */
    public static function file_uploaded(\core\event\draft_file_added $event): void {
        if (!get_config('local_fileanalyzer', 'autoscan')) {
            return;
        }

        $data = $event->get_data();
        $userid = $data['userid'] ?? 0;

        // Recuperamos el/los archivos desde el área draft del usuario.
        $fs = get_file_storage();
        $eventdata = $event->other ?? [];
        $itemid = $eventdata['itemid'] ?? null;

        if ($itemid === null) {
            return;
        }

        $usercontext = \context_user::instance($userid);
        $files = $fs->get_area_files($usercontext->id, 'user', 'draft', $itemid, '', false);

        foreach ($files as $file) {
            if ($file->get_filesize() === 0) {
                continue;
            }

            try {
                // Se crea el scanner y se escanea archivo por archivo.
                // Aquí podríamos reutilizar un scanner, pero en draft suele ser poco volumen.
                $scanner = new scanner();
                $scanner->scan_file($file, $userid);
            } catch (\Throwable $e) {
                debugging(
                    "FileAnalyzer: Error scanning uploaded file: " . $e->getMessage(),
                    DEBUG_DEVELOPER
                );
            }
        }
    }

    /**
     * Evento: `assessable_uploaded` (entregas evaluables: tareas, etc.).
     *
     * Este evento suele traerte `pathnamehashes` (hashes que identifican archivos guardados).
     * Aquí reutilizamos UNA instancia de `scanner` por eficiencia.
     */
    public static function assessable_uploaded(\core\event\assessable_uploaded $event): void {
        if (!get_config('local_fileanalyzer', 'autoscan')) {
            return;
        }

        $data = $event->get_data();
        $userid = $data['userid'] ?? 0;
        $contextid = $data['contextid'] ?? 0;
        $courseid = $data['courseid'] ?? null;

        // `pathnamehashes` viene en `other` y se usa para recuperar cada stored_file.
        $eventother = $data['other'] ?? [];
        $pathnamehashes = $eventother['pathnamehashes'] ?? [];

        $fs = get_file_storage();
        $scanner = new scanner();

        foreach ($pathnamehashes as $hash) {
            $file = $fs->get_file_by_hash($hash);
            if ($file && $file->get_filesize() > 0) {
                try {
                    $scanner->scan_file($file, $userid, $courseid);
                } catch (\Throwable $e) {
                    debugging(
                        "FileAnalyzer: Error scanning assessable file: " . $e->getMessage(),
                        DEBUG_DEVELOPER
                    );
                }
            }
        }
    }
}
