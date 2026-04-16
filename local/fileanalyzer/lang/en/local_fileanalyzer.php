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
 * Cadenas del idioma inglés para local_fileanalyzer.
 *
 * Nota:
 * - Estas cadenas se usan con `get_string('key', 'local_fileanalyzer')`.
 * - Tener `en` + `es` demuestra que el plugin es localizable.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

$string['pluginname'] = 'File Analyzer - Malware Scanner';
$string['privacy:metadata'] = 'The File Analyzer plugin stores scan results linked to uploaded files.';

// Navigation & general.
$string['dashboard'] = 'Security Dashboard';
$string['scanresults'] = 'Scan Results';
$string['quarantine'] = 'Quarantine';
$string['signatures'] = 'Signatures Database';
$string['settings'] = 'Settings';
$string['manualscan'] = 'Manual Scan';

// Dashboard.
$string['totalscans'] = 'Total Scans';
$string['cleanfiles'] = 'Clean Files';
$string['threatsdetected'] = 'Threats Detected';
$string['quarantinedfiles'] = 'Quarantined Files';
$string['pendingscans'] = 'Pending Scans';
$string['recentthreats'] = 'Recent Threats';
$string['scanstoday'] = 'Scans Today';
$string['threatsthisweek'] = 'Threats This Week';
$string['scanactivity'] = 'Scan Activity (Last 30 Days)';
$string['threatsbytype'] = 'Threats by Category';

// Scan statuses.
$string['status_pending'] = 'Pending';
$string['status_clean'] = 'Clean';
$string['status_suspicious'] = 'Suspicious';
$string['status_malware'] = 'Malware Detected';
$string['status_error'] = 'Scan Error';

// Threat levels.
$string['threat_none'] = 'None';
$string['threat_low'] = 'Low';
$string['threat_medium'] = 'Medium';
$string['threat_high'] = 'High';
$string['threat_critical'] = 'Critical';

// Scan engines.
$string['engine_signature'] = 'Signature Analysis';
$string['engine_heuristic'] = 'Heuristic Analysis';
$string['engine_entropy'] = 'Entropy Analysis';
$string['engine_structure'] = 'File Structure Analysis';
$string['engine_clamav'] = 'ClamAV Integration';
$string['engine_virustotal'] = 'VirusTotal API';

// Actions.
$string['action_quarantine'] = 'Quarantine File';
$string['action_release'] = 'Release from Quarantine';
$string['action_delete'] = 'Permanently Delete';
$string['action_rescan'] = 'Rescan File';
$string['action_viewdetails'] = 'View Scan Details';
$string['action_export'] = 'Export Report';

// Settings.
$string['setting_autoscan'] = 'Automatic scanning on upload';
$string['setting_autoscan_desc'] = 'Automatically scan files when they are uploaded to Moodle.';
$string['setting_autoquarantine'] = 'Auto-quarantine detected malware';
$string['setting_autoquarantine_desc'] = 'Automatically quarantine files with threat level High or Critical.';
$string['setting_maxfilesize'] = 'Maximum file size to scan (MB)';
$string['setting_maxfilesize_desc'] = 'Files larger than this will be skipped. Set 0 for no limit.';
$string['setting_clamav_enabled'] = 'Enable ClamAV integration';
$string['setting_clamav_enabled_desc'] = 'Use ClamAV daemon for additional scanning. Requires clamscan or clamdscan installed on server.';
$string['setting_clamav_path'] = 'ClamAV binary path';
$string['setting_clamav_path_desc'] = 'Full path to clamscan or clamdscan binary.';
$string['setting_virustotal_enabled'] = 'Enable VirusTotal API';
$string['setting_virustotal_enabled_desc'] = 'Send file hashes to VirusTotal for reputation checking.';
$string['setting_virustotal_apikey'] = 'VirusTotal API Key';
$string['setting_virustotal_apikey_desc'] = 'Your VirusTotal API key for hash lookups.';
$string['setting_notification_enabled'] = 'Email notifications';
$string['setting_notification_enabled_desc'] = 'Send email alerts when malware is detected.';
$string['setting_notification_recipients'] = 'Notification recipients';
$string['setting_notification_recipients_desc'] = 'Comma-separated email addresses to receive threat alerts.';
$string['setting_quarantine_days'] = 'Quarantine retention (days)';
$string['setting_quarantine_days_desc'] = 'Days to keep quarantined files before automatic deletion. 0 = keep forever.';
$string['setting_scan_extensions'] = 'File extensions to scan';
$string['setting_scan_extensions_desc'] = 'Comma-separated list of extensions to scan. Leave empty to scan all files.';
$string['setting_heuristic_enabled'] = 'Enable heuristic analysis';
$string['setting_heuristic_enabled_desc'] = 'Use behavioral heuristics to detect unknown threats. May increase scan time.';
$string['setting_entropy_enabled'] = 'Enable entropy analysis';
$string['setting_entropy_enabled_desc'] = 'Detect packed/encrypted payloads via Shannon entropy calculation.';

// Messages.
$string['msg_scan_complete'] = 'File scan completed successfully.';
$string['msg_threat_found'] = 'WARNING: Threat detected in file "{$a->filename}" — {$a->threatname}';
$string['msg_quarantined'] = 'File "{$a}" has been quarantined.';
$string['msg_released'] = 'File "{$a}" has been released from quarantine.';
$string['msg_deleted'] = 'Quarantined file permanently deleted.';
$string['msg_no_threats'] = 'No threats detected.';
$string['msg_scan_error'] = 'Error scanning file: {$a}';
$string['msg_file_too_large'] = 'File exceeds maximum scan size and was skipped.';

// Errors.
$string['error_noscanengine'] = 'No scan engines are available. Please configure at least one.';
$string['error_clamav_not_found'] = 'ClamAV binary not found at the configured path.';
$string['error_permission'] = 'You do not have permission to perform this action.';
$string['error_invalid_file'] = 'The specified file could not be found.';

// Tasks.
$string['task_scheduled_scan'] = 'Scheduled file scan';
$string['task_cleanup_quarantine'] = 'Clean up expired quarantine entries';

// Report.
$string['report_title'] = 'File Security Analysis Report';
$string['report_generated'] = 'Report generated on {$a}';
$string['report_scanid'] = 'Scan ID';
$string['report_file'] = 'File';
$string['report_uploadedby'] = 'Uploaded by';
$string['report_scandate'] = 'Scan date';
$string['report_engines'] = 'Engines used';
$string['report_result'] = 'Result';
$string['report_threats'] = 'Threats found';
$string['report_recommendation'] = 'Recommendation';

// Signature categories.
$string['cat_trojan'] = 'Trojan';
$string['cat_worm'] = 'Worm';
$string['cat_ransomware'] = 'Ransomware';
$string['cat_webshell'] = 'Web Shell';
$string['cat_backdoor'] = 'Backdoor';
$string['cat_exploit'] = 'Exploit';
$string['cat_dropper'] = 'Dropper';
$string['cat_miner'] = 'Cryptominer';
$string['cat_phishing'] = 'Phishing';
$string['cat_generic'] = 'Generic Malware';

// Confirm dialogs.
$string['confirm_quarantine'] = 'Are you sure you want to quarantine this file? It will no longer be accessible to users.';
$string['confirm_release'] = 'Are you sure you want to release this file? It will become accessible again.';
$string['confirm_delete'] = 'Are you sure you want to permanently delete this quarantined file? This action cannot be undone.';
