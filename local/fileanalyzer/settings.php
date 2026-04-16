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
 * Página de configuración del plugin (Admin settings).
 *
 * - Todo lo que se declare aquí termina guardado en la tabla de config de Moodle.
 * - Se lee luego con `get_config('local_fileanalyzer', 'clave')`.
 *
 * Estructura:
 * - General (autoscan, autoquarantine, max size, extensiones)
 * - Engines (heuristic, entropy)
 * - Integraciones (ClamAV, VirusTotal)
 * - Notificaciones
 * - Retención de cuarentena
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

defined('MOODLE_INTERNAL') || die();

if ($hassiteconfig) {
    $settings = new admin_settingpage('local_fileanalyzer', get_string('pluginname', 'local_fileanalyzer'));

    // -------------------------------------------------------
    // General
    // -------------------------------------------------------
    $settings->add(new admin_setting_heading(
        'local_fileanalyzer/general_heading',
        'General',
        ''
    ));

    $settings->add(new admin_setting_configcheckbox(
        'local_fileanalyzer/autoscan',
        get_string('setting_autoscan', 'local_fileanalyzer'),
        get_string('setting_autoscan_desc', 'local_fileanalyzer'),
        1
    ));

    $settings->add(new admin_setting_configcheckbox(
        'local_fileanalyzer/autoquarantine',
        get_string('setting_autoquarantine', 'local_fileanalyzer'),
        get_string('setting_autoquarantine_desc', 'local_fileanalyzer'),
        1
    ));

    $settings->add(new admin_setting_configtext(
        'local_fileanalyzer/maxfilesize',
        get_string('setting_maxfilesize', 'local_fileanalyzer'),
        get_string('setting_maxfilesize_desc', 'local_fileanalyzer'),
        '50',
        PARAM_INT
    ));

    $settings->add(new admin_setting_configtext(
        'local_fileanalyzer/scan_extensions',
        get_string('setting_scan_extensions', 'local_fileanalyzer'),
        get_string('setting_scan_extensions_desc', 'local_fileanalyzer'),
        'exe,bat,cmd,com,scr,pif,vbs,vbe,js,jse,wsf,wsh,ps1,msi,dll,php,phtml,php3,php4,php5,php7,phps,cgi,pl,py,sh,jar,war,svg,html,htm,doc,docx,docm,xls,xlsx,xlsm,ppt,pptx,pptm,pdf,zip,rar,7z,tar,gz',
        PARAM_TEXT
    ));

    // -------------------------------------------------------
    // Engines (activar/desactivar)
    // -------------------------------------------------------
    $settings->add(new admin_setting_heading(
        'local_fileanalyzer/engines_heading',
        'Scan Engines',
        ''
    ));

    $settings->add(new admin_setting_configcheckbox(
        'local_fileanalyzer/heuristic_enabled',
        get_string('setting_heuristic_enabled', 'local_fileanalyzer'),
        get_string('setting_heuristic_enabled_desc', 'local_fileanalyzer'),
        1
    ));

    $settings->add(new admin_setting_configcheckbox(
        'local_fileanalyzer/entropy_enabled',
        get_string('setting_entropy_enabled', 'local_fileanalyzer'),
        get_string('setting_entropy_enabled_desc', 'local_fileanalyzer'),
        1
    ));

    // -------------------------------------------------------
    // ClamAV
    // -------------------------------------------------------
    $settings->add(new admin_setting_heading(
        'local_fileanalyzer/clamav_heading',
        'ClamAV Integration',
        ''
    ));

    $settings->add(new admin_setting_configcheckbox(
        'local_fileanalyzer/clamav_enabled',
        get_string('setting_clamav_enabled', 'local_fileanalyzer'),
        get_string('setting_clamav_enabled_desc', 'local_fileanalyzer'),
        0
    ));

    $settings->add(new admin_setting_configtext(
        'local_fileanalyzer/clamav_path',
        get_string('setting_clamav_path', 'local_fileanalyzer'),
        get_string('setting_clamav_path_desc', 'local_fileanalyzer'),
        '/usr/bin/clamscan',
        PARAM_TEXT
    ));

    // -------------------------------------------------------
    // VirusTotal (consulta por hash)
    // -------------------------------------------------------
    $settings->add(new admin_setting_heading(
        'local_fileanalyzer/virustotal_heading',
        'VirusTotal API',
        ''
    ));

    $settings->add(new admin_setting_configcheckbox(
        'local_fileanalyzer/virustotal_enabled',
        get_string('setting_virustotal_enabled', 'local_fileanalyzer'),
        get_string('setting_virustotal_enabled_desc', 'local_fileanalyzer'),
        0
    ));

    $settings->add(new admin_setting_configpasswordunmask(
        'local_fileanalyzer/virustotal_apikey',
        get_string('setting_virustotal_apikey', 'local_fileanalyzer'),
        get_string('setting_virustotal_apikey_desc', 'local_fileanalyzer'),
        ''
    ));

    // -------------------------------------------------------
    // Notificaciones
    // -------------------------------------------------------
    $settings->add(new admin_setting_heading(
        'local_fileanalyzer/notifications_heading',
        'Notifications',
        ''
    ));

    $settings->add(new admin_setting_configcheckbox(
        'local_fileanalyzer/notification_enabled',
        get_string('setting_notification_enabled', 'local_fileanalyzer'),
        get_string('setting_notification_enabled_desc', 'local_fileanalyzer'),
        1
    ));

    $settings->add(new admin_setting_configtext(
        'local_fileanalyzer/notification_recipients',
        get_string('setting_notification_recipients', 'local_fileanalyzer'),
        get_string('setting_notification_recipients_desc', 'local_fileanalyzer'),
        '',
        PARAM_TEXT
    ));

    // -------------------------------------------------------
    // Cuarentena
    // -------------------------------------------------------
    $settings->add(new admin_setting_heading(
        'local_fileanalyzer/quarantine_heading',
        'Quarantine',
        ''
    ));

    $settings->add(new admin_setting_configtext(
        'local_fileanalyzer/quarantine_days',
        get_string('setting_quarantine_days', 'local_fileanalyzer'),
        get_string('setting_quarantine_days_desc', 'local_fileanalyzer'),
        '90',
        PARAM_INT
    ));

    $ADMIN->add('localplugins', $settings);

    // Añade acceso directo al dashboard desde el árbol de administración (Reports).
    $ADMIN->add('reports', new admin_externalpage(
        'local_fileanalyzer_dashboard',
        get_string('dashboard', 'local_fileanalyzer'),
        new moodle_url('/local/fileanalyzer/index.php'),
        'local/fileanalyzer:viewreports'
    ));
}
