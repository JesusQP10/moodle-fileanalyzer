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

namespace local_fileanalyzer\privacy;

use core_privacy\local\metadata\collection;
use core_privacy\local\request\approved_contextlist;
use core_privacy\local\request\approved_userlist;
use core_privacy\local\request\contextlist;
use core_privacy\local\request\userlist;
use core_privacy\local\request\writer;

/**
 * Implementación del subsistema de privacidad (GDPR) para el plugin.
 *
 * - Moodle tiene una API para que los plugins declaren qué datos personales guardan.
 * - También define cómo exportarlos y borrarlos si el usuario lo solicita.
 *
 * En este plugin, lo más “personal” es:
 * - `userid` asociado al scan
 * - `filename` (puede contener datos si el usuario sube cosas con nombres sensibles)
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class provider implements
    \core_privacy\local\metadata\provider,
    \core_privacy\local\request\core_userlist_provider,
    \core_privacy\local\request\plugin\provider {

    /**
     * @inheritDoc
     */
    public static function get_metadata(collection $collection): collection {
        // Declaramos la tabla y columnas relevantes para privacidad.
        $collection->add_database_table('local_fileanalyzer_scans', [
            'contenthash' => 'privacy:metadata',
            'filename' => 'privacy:metadata',
            'userid' => 'privacy:metadata',
            'status' => 'privacy:metadata',
            'timecreated' => 'privacy:metadata',
        ], 'privacy:metadata');

        return $collection;
    }

    /**
     * @inheritDoc
     */
    public static function get_contexts_for_userid(int $userid): contextlist {
        // Este plugin trabaja a nivel de sistema (no por curso/módulo), por eso devuelve el contexto del sistema.
        $contextlist = new contextlist();
        $contextlist->add_system_context();
        return $contextlist;
    }

    /**
     * @inheritDoc
     */
    public static function get_users_in_context(userlist $userlist): void {
        global $DB;
        $context = $userlist->get_context();
        if ($context->contextlevel !== CONTEXT_SYSTEM) {
            return;
        }
        // Sacamos los userids que aparecen en scans (distintos).
        $sql = "SELECT DISTINCT userid FROM {local_fileanalyzer_scans} WHERE userid > 0";
        $userids = $DB->get_fieldset_sql($sql);
        $userlist->add_users($userids);
    }

    /**
     * @inheritDoc
     */
    public static function export_user_data(approved_contextlist $contextlist): void {
        global $DB;
        $userid = $contextlist->get_user()->id;
        $records = $DB->get_records('local_fileanalyzer_scans', ['userid' => $userid]);
        foreach ($records as $record) {
            // Exportamos datos “humanos” (fecha formateada, estado, nivel).
            writer::with_context(\context_system::instance())->export_data(
                ['local_fileanalyzer', 'scans', $record->id],
                (object) [
                    'filename' => $record->filename,
                    'status' => $record->status,
                    'threatlevel' => $record->threatlevel,
                    'timescanned' => userdate($record->timescanned ?? $record->timecreated),
                ]
            );
        }
    }

    /**
     * @inheritDoc
     */
    public static function delete_data_for_all_users_in_context(\context $context): void {
        global $DB;
        if ($context->contextlevel === CONTEXT_SYSTEM) {
            // Borrado global (system context): elimina todas las entradas del plugin.
            $DB->delete_records('local_fileanalyzer_scans');
            $DB->delete_records('local_fileanalyzer_quarantine');
        }
    }

    /**
     * @inheritDoc
     */
    public static function delete_data_for_user(approved_contextlist $contextlist): void {
        global $DB;
        $userid = $contextlist->get_user()->id;
        // Borrado por usuario: elimina scans de ese usuario.
        $DB->delete_records('local_fileanalyzer_scans', ['userid' => $userid]);
    }

    /**
     * @inheritDoc
     */
    public static function delete_data_for_users(approved_userlist $userlist): void {
        global $DB;
        $context = $userlist->get_context();
        if ($context->contextlevel !== CONTEXT_SYSTEM) {
            return;
        }
        $userids = $userlist->get_userids();
        if (empty($userids)) {
            return;
        }
        // Borrado en lote.
        [$insql, $params] = $DB->get_in_or_equal($userids, SQL_PARAMS_NAMED);
        $DB->delete_records_select('local_fileanalyzer_scans', "userid {$insql}", $params);
    }
}
