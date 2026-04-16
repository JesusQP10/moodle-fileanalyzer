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
 * Registro de servicios externos (AJAX) para Moodle.
 *
 * - Cada entrada aquí “publica” una función externa para que el frontend pueda llamarla por AJAX.
 * - La implementación real está en `classes/external.php`.
 * - `capabilities` limita quién puede llamar cada endpoint.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

defined('MOODLE_INTERNAL') || die();

$functions = [
    'local_fileanalyzer_get_dashboard_stats' => [
        'classname'   => '\local_fileanalyzer\external',
        'methodname'  => 'get_dashboard_stats',
        'description' => 'Get dashboard statistics for file scanning',
        'type'        => 'read',
        'ajax'        => true,
        'capabilities' => 'local/fileanalyzer:viewreports',
    ],
    'local_fileanalyzer_get_recent_scans' => [
        'classname'   => '\local_fileanalyzer\external',
        'methodname'  => 'get_recent_scans',
        'description' => 'Get list of recent file scan results',
        'type'        => 'read',
        'ajax'        => true,
        'capabilities' => 'local/fileanalyzer:viewreports',
    ],
    'local_fileanalyzer_quarantine_file' => [
        'classname'   => '\local_fileanalyzer\external',
        'methodname'  => 'quarantine_file',
        'description' => 'Quarantine a file identified as malicious',
        'type'        => 'write',
        'ajax'        => true,
        'capabilities' => 'local/fileanalyzer:managequarantine',
    ],
    'local_fileanalyzer_release_file' => [
        'classname'   => '\local_fileanalyzer\external',
        'methodname'  => 'release_file',
        'description' => 'Release a file from quarantine',
        'type'        => 'write',
        'ajax'        => true,
        'capabilities' => 'local/fileanalyzer:managequarantine',
    ],
];
