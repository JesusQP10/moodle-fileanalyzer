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

defined('MOODLE_INTERNAL') || die();

require_once("$CFG->libdir/externallib.php");

use core_external\external_api;
use core_external\external_function_parameters;
use core_external\external_single_structure;
use core_external\external_multiple_structure;
use core_external\external_value;

/**
 * API externa (AJAX) del plugin.
 *
 * En Moodle, las llamadas AJAX suelen ir por “external functions”:
 * - cada función define: parámetros, implementación y tipo de retorno
 * - y se registran en `db/services.php`
 *
 * Seguridad (muy importante):
 * - `validate_context()` asegura que la llamada ocurre en un contexto válido
 * - `require_capability()` protege acciones según permisos (roles)
 * - `validate_parameters()` evita que entren tipos raros/inyectados
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class external extends external_api {

    // -------------------------------------------------------
    // get_dashboard_stats
    // -------------------------------------------------------
    public static function get_dashboard_stats_parameters(): external_function_parameters {
        return new external_function_parameters([]);
    }

    public static function get_dashboard_stats(): array {
        global $DB;

        $context = \context_system::instance();
        self::validate_context($context);
        require_capability('local/fileanalyzer:viewreports', $context);

        // Fechas “de referencia” para estadísticas (hoy / última semana).
        $now = time();
        $todaystart = mktime(0, 0, 0);
        $weekstart = $now - (7 * 86400);

        // Las estadísticas son simples: son conteos contra tablas del plugin.
        return [
            'total_scans' => $DB->count_records('local_fileanalyzer_scans'),
            'clean_files' => $DB->count_records('local_fileanalyzer_scans', ['status' => 'clean']),
            'threats_detected' => $DB->count_records_select(
                'local_fileanalyzer_scans',
                "status IN ('malware', 'suspicious')"
            ),
            'quarantined_files' => $DB->count_records('local_fileanalyzer_quarantine', ['released' => 0]),
            'pending_scans' => $DB->count_records('local_fileanalyzer_scans', ['status' => 'pending']),
            'scans_today' => $DB->count_records_select(
                'local_fileanalyzer_scans',
                'timescanned >= :today',
                ['today' => $todaystart]
            ),
            'threats_this_week' => $DB->count_records_select(
                'local_fileanalyzer_scans',
                "status IN ('malware', 'suspicious') AND timescanned >= :weekstart",
                ['weekstart' => $weekstart]
            ),
        ];
    }

    public static function get_dashboard_stats_returns(): external_single_structure {
        return new external_single_structure([
            'total_scans' => new external_value(PARAM_INT),
            'clean_files' => new external_value(PARAM_INT),
            'threats_detected' => new external_value(PARAM_INT),
            'quarantined_files' => new external_value(PARAM_INT),
            'pending_scans' => new external_value(PARAM_INT),
            'scans_today' => new external_value(PARAM_INT),
            'threats_this_week' => new external_value(PARAM_INT),
        ]);
    }

    // -------------------------------------------------------
    // get_recent_scans
    // -------------------------------------------------------
    public static function get_recent_scans_parameters(): external_function_parameters {
        return new external_function_parameters([
            'limit' => new external_value(PARAM_INT, 'Number of results', VALUE_DEFAULT, 20),
            'offset' => new external_value(PARAM_INT, 'Offset', VALUE_DEFAULT, 0),
            'status' => new external_value(PARAM_TEXT, 'Filter by status', VALUE_DEFAULT, ''),
        ]);
    }

    public static function get_recent_scans(int $limit = 20, int $offset = 0, string $status = ''): array {
        global $DB;

        $context = \context_system::instance();
        self::validate_context($context);
        require_capability('local/fileanalyzer:viewreports', $context);

        // Validación defensiva: Moodle normaliza parámetros y aplica defaults.
        $params = self::validate_parameters(self::get_recent_scans_parameters(), [
            'limit' => $limit,
            'offset' => $offset,
            'status' => $status,
        ]);

        // Construimos un WHERE incremental para permitir filtro por estado.
        $where = '1=1';
        $sqlparams = [];
        if (!empty($params['status'])) {
            $where .= ' AND status = :status';
            $sqlparams['status'] = $params['status'];
        }

        // Tope de seguridad: aunque pidan 1 millón, devolvemos como mucho 100.
        $records = $DB->get_records_select(
            'local_fileanalyzer_scans',
            $where,
            $sqlparams,
            'timescanned DESC',
            '*',
            $params['offset'],
            min($params['limit'], 100)
        );

        $results = [];
        foreach ($records as $r) {
            $uploader = '';
            if ($r->userid > 0) {
                // En UI queda más bonito mostrar nombre completo, no solo ID.
                $user = $DB->get_record('user', ['id' => $r->userid], 'firstname, lastname');
                if ($user) {
                    $uploader = fullname($user);
                }
            }

            $results[] = [
                'id' => (int) $r->id,
                'filename' => $r->filename,
                'filesize' => (int) $r->filesize,
                'mimetype' => $r->mimetype ?? '',
                'status' => $r->status,
                'threatlevel' => (int) $r->threatlevel,
                'threats_found' => $r->threats_found ?? '[]',
                'quarantined' => (int) $r->quarantined,
                'scan_duration' => (float) $r->scan_duration,
                'uploader' => $uploader,
                'timescanned' => (int) ($r->timescanned ?? 0),
            ];
        }

        return $results;
    }

    public static function get_recent_scans_returns(): external_multiple_structure {
        return new external_multiple_structure(
            new external_single_structure([
                'id' => new external_value(PARAM_INT),
                'filename' => new external_value(PARAM_TEXT),
                'filesize' => new external_value(PARAM_INT),
                'mimetype' => new external_value(PARAM_TEXT),
                'status' => new external_value(PARAM_TEXT),
                'threatlevel' => new external_value(PARAM_INT),
                'threats_found' => new external_value(PARAM_RAW),
                'quarantined' => new external_value(PARAM_INT),
                'scan_duration' => new external_value(PARAM_FLOAT),
                'uploader' => new external_value(PARAM_TEXT),
                'timescanned' => new external_value(PARAM_INT),
            ])
        );
    }

    // -------------------------------------------------------
    // quarantine_file
    // -------------------------------------------------------
    public static function quarantine_file_parameters(): external_function_parameters {
        return new external_function_parameters([
            'scanid' => new external_value(PARAM_INT, 'Scan record ID'),
        ]);
    }

    public static function quarantine_file(int $scanid): array {
        global $DB;

        $context = \context_system::instance();
        self::validate_context($context);
        require_capability('local/fileanalyzer:managequarantine', $context);

        $params = self::validate_parameters(self::quarantine_file_parameters(), ['scanid' => $scanid]);
        $scan = $DB->get_record('local_fileanalyzer_scans', ['id' => $params['scanid']], '*', MUST_EXIST);

        // Acción sensible: cuarentena. Se delega al `scanner` para no duplicar lógica.
        $scanner = new scanner();
        $scanner->quarantine_file($scan);

        return ['success' => true, 'message' => get_string('msg_quarantined', 'local_fileanalyzer', $scan->filename)];
    }

    public static function quarantine_file_returns(): external_single_structure {
        return new external_single_structure([
            'success' => new external_value(PARAM_BOOL),
            'message' => new external_value(PARAM_TEXT),
        ]);
    }

    // -------------------------------------------------------
    // release_file
    // -------------------------------------------------------
    public static function release_file_parameters(): external_function_parameters {
        return new external_function_parameters([
            'quarantineid' => new external_value(PARAM_INT, 'Quarantine record ID'),
        ]);
    }

    public static function release_file(int $quarantineid): array {
        $context = \context_system::instance();
        self::validate_context($context);
        require_capability('local/fileanalyzer:managequarantine', $context);

        $params = self::validate_parameters(self::release_file_parameters(), ['quarantineid' => $quarantineid]);

        // “Liberar” = cambiar estado en tablas del plugin (no restaura binarios).
        $scanner = new scanner();
        $scanner->release_from_quarantine($params['quarantineid']);

        return ['success' => true, 'message' => get_string('msg_released', 'local_fileanalyzer', '')];
    }

    public static function release_file_returns(): external_single_structure {
        return new external_single_structure([
            'success' => new external_value(PARAM_BOOL),
            'message' => new external_value(PARAM_TEXT),
        ]);
    }
}
