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
 * Funciones “lib.php” del plugin (hooks opcionales de Moodle).
 *
 * - Moodle busca funciones con nombres especiales para extender navegación/menús.
 * - Aquí añadimos un acceso al dashboard dentro de “Reports” si el usuario tiene permiso.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

defined('MOODLE_INTERNAL') || die();

/**
 * Hook: navegación global.
 *
 * @param global_navigation $navigation
 */
function local_fileanalyzer_extend_navigation(global_navigation $navigation): void {
    // Nada que hacer en el nav global — árbol de administración.
}

/**
 * Hook: navegación de settings.
 *
 * Añade un enlace al dashboard dentro de “Reports” si:
 * - el nodo existe, y
 * - el usuario tiene `local/fileanalyzer:viewreports`.
 *
 * @param settings_navigation $settingsnav
 * @param context $context
 */
function local_fileanalyzer_extend_settings_navigation(settings_navigation $settingsnav, context $context): void {
    if (!has_capability('local/fileanalyzer:viewreports', \context_system::instance())) {
        return;
    }

    $reportsnode = $settingsnav->find('reports', \navigation_node::TYPE_SETTING);
    if (!$reportsnode) {
        return;
    }

    $reportsnode->add(
        get_string('dashboard', 'local_fileanalyzer'),
        new moodle_url('/local/fileanalyzer/index.php'),
        \navigation_node::TYPE_SETTING,
        null,
        'local_fileanalyzer_dashboard',
        new pix_icon('i/report', '')
    );
}
