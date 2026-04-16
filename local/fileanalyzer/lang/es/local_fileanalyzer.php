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
 * Cadenas en español para local_fileanalyzer.
 *
 * - Aquí van los textos que se muestran en la UI (para no “hardcodear” strings).
 * - Moodle las obtiene con `get_string('clave', 'local_fileanalyzer')`.
 * - Tener `es` y `en` te ayuda si te piden “internacionalización”.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

$string['pluginname'] = 'File Analyzer - Escáner de Malware';
$string['privacy:metadata'] = 'El plugin File Analyzer almacena resultados de escaneo vinculados a archivos subidos.';

// Navegación y general.
$string['dashboard'] = 'Panel de Seguridad';
$string['scanresults'] = 'Resultados de Escaneo';
$string['quarantine'] = 'Cuarentena';
$string['signatures'] = 'Base de Datos de Firmas';
$string['settings'] = 'Configuración';
$string['manualscan'] = 'Escaneo Manual';

// Panel.
$string['totalscans'] = 'Escaneos Totales';
$string['cleanfiles'] = 'Archivos Limpios';
$string['threatsdetected'] = 'Amenazas Detectadas';
$string['quarantinedfiles'] = 'Archivos en Cuarentena';
$string['pendingscans'] = 'Escaneos Pendientes';
$string['recentthreats'] = 'Amenazas Recientes';
$string['scanstoday'] = 'Escaneos Hoy';
$string['threatsthisweek'] = 'Amenazas Esta Semana';
$string['scanactivity'] = 'Actividad de Escaneo (Últimos 30 Días)';
$string['threatsbytype'] = 'Amenazas por Categoría';

// Estados de escaneo.
$string['status_pending'] = 'Pendiente';
$string['status_clean'] = 'Limpio';
$string['status_suspicious'] = 'Sospechoso';
$string['status_malware'] = 'Malware Detectado';
$string['status_error'] = 'Error de Escaneo';

// Niveles de amenaza.
$string['threat_none'] = 'Ninguna';
$string['threat_low'] = 'Baja';
$string['threat_medium'] = 'Media';
$string['threat_high'] = 'Alta';
$string['threat_critical'] = 'Crítica';

// Motores de escaneo.
$string['engine_signature'] = 'Análisis por Firmas';
$string['engine_heuristic'] = 'Análisis Heurístico';
$string['engine_entropy'] = 'Análisis de Entropía';
$string['engine_structure'] = 'Análisis de Estructura';
$string['engine_clamav'] = 'Integración ClamAV';
$string['engine_virustotal'] = 'API de VirusTotal';

// Acciones.
$string['action_quarantine'] = 'Poner en Cuarentena';
$string['action_release'] = 'Liberar de Cuarentena';
$string['action_delete'] = 'Eliminar Permanentemente';
$string['action_rescan'] = 'Re-escanear Archivo';
$string['action_viewdetails'] = 'Ver Detalles del Escaneo';
$string['action_export'] = 'Exportar Informe';

// Configuración.
$string['setting_autoscan'] = 'Escaneo automático al subir';
$string['setting_autoscan_desc'] = 'Escanear archivos automáticamente cuando se suben a Moodle.';
$string['setting_autoquarantine'] = 'Auto-cuarentena de malware detectado';
$string['setting_autoquarantine_desc'] = 'Poner en cuarentena automáticamente archivos con nivel de amenaza Alto o Crítico.';
$string['setting_maxfilesize'] = 'Tamaño máximo a escanear (MB)';
$string['setting_maxfilesize_desc'] = 'Archivos mayores serán omitidos. 0 = sin límite.';
$string['setting_clamav_enabled'] = 'Activar integración ClamAV';
$string['setting_clamav_enabled_desc'] = 'Usar el demonio ClamAV para escaneo adicional. Requiere clamscan o clamdscan instalado.';
$string['setting_clamav_path'] = 'Ruta del binario ClamAV';
$string['setting_clamav_path_desc'] = 'Ruta completa a clamscan o clamdscan.';
$string['setting_virustotal_enabled'] = 'Activar API de VirusTotal';
$string['setting_virustotal_enabled_desc'] = 'Enviar hashes de archivos a VirusTotal para verificación de reputación.';
$string['setting_virustotal_apikey'] = 'Clave API de VirusTotal';
$string['setting_virustotal_apikey_desc'] = 'Tu clave API de VirusTotal para consultas de hash.';
$string['setting_notification_enabled'] = 'Notificaciones por email';
$string['setting_notification_enabled_desc'] = 'Enviar alertas por email cuando se detecte malware.';
$string['setting_notification_recipients'] = 'Destinatarios de notificaciones';
$string['setting_notification_recipients_desc'] = 'Direcciones email separadas por comas para recibir alertas.';
$string['setting_quarantine_days'] = 'Retención en cuarentena (días)';
$string['setting_quarantine_days_desc'] = 'Días para mantener archivos en cuarentena antes de eliminarlos. 0 = mantener siempre.';
$string['setting_scan_extensions'] = 'Extensiones a escanear';
$string['setting_scan_extensions_desc'] = 'Lista separada por comas. Vacío = escanear todo.';
$string['setting_heuristic_enabled'] = 'Activar análisis heurístico';
$string['setting_heuristic_enabled_desc'] = 'Usar heurísticas de comportamiento para detectar amenazas desconocidas.';
$string['setting_entropy_enabled'] = 'Activar análisis de entropía';
$string['setting_entropy_enabled_desc'] = 'Detectar payloads empaquetados/cifrados mediante cálculo de entropía de Shannon.';

// Mensajes.
$string['msg_scan_complete'] = 'Escaneo de archivo completado correctamente.';
$string['msg_threat_found'] = 'ALERTA: Amenaza detectada en "{$a->filename}" — {$a->threatname}';
$string['msg_quarantined'] = 'El archivo "{$a}" ha sido puesto en cuarentena.';
$string['msg_released'] = 'El archivo "{$a}" ha sido liberado de cuarentena.';
$string['msg_deleted'] = 'Archivo en cuarentena eliminado permanentemente.';
$string['msg_no_threats'] = 'No se detectaron amenazas.';
$string['msg_scan_error'] = 'Error al escanear archivo: {$a}';
$string['msg_file_too_large'] = 'El archivo excede el tamaño máximo de escaneo y fue omitido.';

// Errores.
$string['error_noscanengine'] = 'No hay motores de escaneo disponibles. Configure al menos uno.';
$string['error_clamav_not_found'] = 'Binario de ClamAV no encontrado en la ruta configurada.';
$string['error_permission'] = 'No tiene permisos para realizar esta acción.';
$string['error_invalid_file'] = 'El archivo especificado no se pudo encontrar.';

// Tareas.
$string['task_scheduled_scan'] = 'Escaneo programado de archivos';
$string['task_cleanup_quarantine'] = 'Limpieza de cuarentena caducada';

// Informe.
$string['report_title'] = 'Informe de Análisis de Seguridad de Archivos';
$string['report_generated'] = 'Informe generado el {$a}';
$string['report_scanid'] = 'ID de Escaneo';
$string['report_file'] = 'Archivo';
$string['report_uploadedby'] = 'Subido por';
$string['report_scandate'] = 'Fecha de escaneo';
$string['report_engines'] = 'Motores utilizados';
$string['report_result'] = 'Resultado';
$string['report_threats'] = 'Amenazas encontradas';
$string['report_recommendation'] = 'Recomendación';

// Categorías de firmas.
$string['cat_trojan'] = 'Troyano';
$string['cat_worm'] = 'Gusano';
$string['cat_ransomware'] = 'Ransomware';
$string['cat_webshell'] = 'Web Shell';
$string['cat_backdoor'] = 'Puerta Trasera';
$string['cat_exploit'] = 'Exploit';
$string['cat_dropper'] = 'Dropper';
$string['cat_miner'] = 'Criptominero';
$string['cat_phishing'] = 'Phishing';
$string['cat_generic'] = 'Malware Genérico';

// Diálogos de confirmación.
$string['confirm_quarantine'] = '¿Está seguro de poner este archivo en cuarentena? Los usuarios no podrán acceder a él.';
$string['confirm_release'] = '¿Está seguro de liberar este archivo? Volverá a ser accesible.';
$string['confirm_delete'] = '¿Está seguro de eliminar permanentemente este archivo? Esta acción no se puede deshacer.';
