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
 * Script post-instalación: valores por defecto.
 *
 * - Cuando instalas el plugin, Moodle ejecuta `xmldb_<component>_install()`.
 * - Aquí dejamos configuraciones “sensatas” para que el plugin funcione sin tocar nada.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

defined('MOODLE_INTERNAL') || die();

function xmldb_local_fileanalyzer_install() {
    // Valores por defecto (pueden cambiarse en `settings.php`).
    set_config('autoscan', 1, 'local_fileanalyzer');
    set_config('autoquarantine', 1, 'local_fileanalyzer');
    set_config('maxfilesize', 50, 'local_fileanalyzer');
    set_config('heuristic_enabled', 1, 'local_fileanalyzer');
    set_config('entropy_enabled', 1, 'local_fileanalyzer');
    set_config('clamav_enabled', 0, 'local_fileanalyzer');
    set_config('clamav_path', '/usr/bin/clamscan', 'local_fileanalyzer');
    set_config('virustotal_enabled', 0, 'local_fileanalyzer');
    set_config('notification_enabled', 1, 'local_fileanalyzer');
    set_config('quarantine_days', 90, 'local_fileanalyzer');

    return true;
}
