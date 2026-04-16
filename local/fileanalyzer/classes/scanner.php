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

use local_fileanalyzer\engine\scan_engine_interface;
use local_fileanalyzer\engine\signature_engine;
use local_fileanalyzer\engine\heuristic_engine;
use local_fileanalyzer\engine\entropy_engine;
use local_fileanalyzer\engine\clamav_engine;
use local_fileanalyzer\engine\virustotal_engine;

/**
 * Orquestador principal de escaneo.
 *
 * Idea en modo estudiante:
 * - Este archivo NO “detecta” nada por sí solo.
 * - Su trabajo es coordinar varios engines (motores) y producir un resultado final único.
 *
 * Flujo típico:
 * 1) Recibe un \stored_file (archivo interno de Moodle)
 * 2) Aplica filtros (tamaño / extensión / caché por hash)
 * 3) Copia a un temporal del sistema (para que los engines trabajen sobre una ruta real)
 * 4) Ejecuta engines disponibles y consolida el “peor” estado + nivel máximo
 * 5) Guarda un registro en BD y, si procede, cuarentena y notificación
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class scanner {

    /** @var scan_engine_interface[] Registered engines. */
    private array $engines = [];

    /**
     * Constructor.
     *
     * Registro de engines “conocidos”. Ojo:
     * - Que estén registrados no significa que se ejecuten siempre.
     * - La decisión real se toma en `get_available_engines()` con `is_available()`.
     */
    public function __construct() {
        $this->register_engine(new signature_engine());
        $this->register_engine(new heuristic_engine());
        $this->register_engine(new entropy_engine());
        $this->register_engine(new clamav_engine());
        $this->register_engine(new virustotal_engine());
    }

    /**
     * Registra un engine en el orquestador.
     *
     * Se indexa por `get_name()` para que:
     * - sea fácil identificar resultados por nombre
     * - un engine con el mismo nombre “pise” al anterior (evita duplicados)
     */
    public function register_engine(scan_engine_interface $engine): void {
        $this->engines[$engine->get_name()] = $engine;
    }

    /**
     * Devuelve solo los engines que se pueden usar ahora mismo.
     *
     * `is_available()` normalmente depende de:
     * - configuración (enabled/disabled)
     * - prerequisitos del sistema (ej. ClamAV instalado y ejecutable)
     */
    public function get_available_engines(): array {
        return array_filter($this->engines, fn($e) => $e->is_available());
    }

    /**
     * Escanea un archivo de Moodle usando todos los engines disponibles.
     *
     * Devuelve el “registro de escaneo” guardado en BD (tabla `local_fileanalyzer_scans`).
     *
     * @param \stored_file $file Archivo interno de Moodle.
     * @param int|null $userid Usuario que subió el archivo (si se conoce).
     * @param int|null $courseid Curso asociado (si aplica).
     * @return object Registro insertado/recuperado de BD.
     */
    public function scan_file(\stored_file $file, ?int $userid = null, ?int $courseid = null): object {
        global $DB;

        $contenthash = $file->get_contenthash();
        $filename = $file->get_filename();
        $mimetype = $file->get_mimetype();
        $filesize = $file->get_filesize();

        // 1) Filtro por tamaño máximo.
        // Si el archivo es demasiado grande, preferimos registrar un error y no gastar CPU/RAM.
        $maxsize = (int) get_config('local_fileanalyzer', 'maxfilesize');
        if ($maxsize > 0 && $filesize > ($maxsize * 1048576)) {
            // Archivo demasiado grande: se registra como `error` para que quede evidencia.
            $record = new \stdClass();
            $record->contenthash = $contenthash;
            $record->filename = $filename;
            $record->filepath = $file->get_filepath();
            $record->filesize = $filesize;
            $record->mimetype = $mimetype;
            $record->userid = $userid ?? 0;
            $record->courseid = $courseid;
            $record->status = 'error';
            $record->threatlevel = 0;
            $record->threats_found = json_encode([]);
            $record->scan_engines = json_encode([]);
            $record->quarantined = 0;
            $record->scan_duration = 0;
            $record->timecreated = time();
            $record->timescanned = time();
            $record->id = $DB->insert_record('local_fileanalyzer_scans', $record);
            return $record;
        }

        // 2) Caché por hash (1h).
        // Si el contenido es el mismo, reusar resultado evita re-escaneo repetido (mejora rendimiento).
        $recent = $DB->get_record_sql(
            "SELECT * FROM {local_fileanalyzer_scans}
             WHERE contenthash = :hash AND timescanned > :since
             ORDER BY timescanned DESC LIMIT 1",
            ['hash' => $contenthash, 'since' => time() - 3600]
        );
        if ($recent) {
            return $recent;
        }

        // 3) Copia a fichero temporal del SO.
        // Muchos engines (ClamAV, consultas por hash, etc.) trabajan mejor con una ruta real.
        $tmpfile = tempnam(sys_get_temp_dir(), 'mfa_');
        $file->copy_content_to($tmpfile);

        // 4) Filtro por extensión.
        // Esto permite decir “solo escanea .pdf,.docx,.zip…” para recortar coste si lo necesitas.
        if (!$this->should_scan_extension($filename)) {
            @unlink($tmpfile);
            $record = new \stdClass();
            $record->contenthash = $contenthash;
            $record->filename = $filename;
            $record->filepath = $file->get_filepath();
            $record->filesize = $filesize;
            $record->mimetype = $mimetype;
            $record->userid = $userid ?? 0;
            $record->courseid = $courseid;
            $record->status = 'clean';
            $record->threatlevel = 0;
            $record->threats_found = json_encode([]);
            // Guardamos un “resultado sintético” para que en UI se entienda por qué no se escaneó.
            $record->scan_engines = json_encode(['skipped' => 'Extension not in scan list']);
            $record->quarantined = 0;
            $record->scan_duration = 0;
            $record->timecreated = time();
            $record->timescanned = time();
            $record->id = $DB->insert_record('local_fileanalyzer_scans', $record);
            return $record;
        }

        $starttime = microtime(true);
        $allthreats = [];
        $engineresults = [];
        $maxthreatlevel = 0;
        $worststatus = 'clean';

        // 5) Ejecución de engines.
        // Importante: consolidamos el “peor estado” y el nivel máximo.
        // Regla rápida:
        // - si algún engine dice malware => global malware
        // - si no, pero alguno dice suspicious => global suspicious
        // - error solo domina si todo lo demás era clean
        foreach ($this->get_available_engines() as $engine) {
            try {
                $result = $engine->scan($tmpfile, $filename, $mimetype);
                $engineresults[] = $result->to_array();

                foreach ($result->threats as $threat) {
                    $allthreats[] = $threat;
                }

                $maxthreatlevel = max($maxthreatlevel, $result->threatlevel);

                // Escalado de estado global (por severidad).
                if ($result->status === 'malware') {
                    $worststatus = 'malware';
                } else if ($result->status === 'suspicious' && $worststatus !== 'malware') {
                    $worststatus = 'suspicious';
                } else if ($result->status === 'error' && $worststatus === 'clean') {
                    $worststatus = 'error';
                }
            } catch (\Throwable $e) {
                // Si un engine revienta, no paramos el resto.
                // Registramos el fallo como “resultado de engine en error” para depurar después.
                $engineresults[] = [
                    'engine' => $engine->get_name(),
                    'status' => 'error',
                    'threatlevel' => 0,
                    'threats' => [],
                    'duration' => 0,
                    'metadata' => ['error' => $e->getMessage()],
                ];
            }
        }

        @unlink($tmpfile);

        $totalduration = microtime(true) - $starttime;

        // 6) Persistencia del resultado consolidado en BD.
        $record = new \stdClass();
        $record->contenthash = $contenthash;
        $record->filename = $filename;
        $record->filepath = $file->get_filepath();
        $record->filesize = $filesize;
        $record->mimetype = $mimetype;
        $record->userid = $userid ?? 0;
        $record->courseid = $courseid;
        $record->status = $worststatus;
        $record->threatlevel = $maxthreatlevel;
        $record->threats_found = json_encode($allthreats);
        $record->scan_engines = json_encode($engineresults);
        $record->quarantined = 0;
        $record->scan_duration = $totalduration;
        $record->timecreated = time();
        $record->timescanned = time();

        $record->id = $DB->insert_record('local_fileanalyzer_scans', $record);

        // 7) Post-acciones: cuarentena automática.
        // Por defecto la regla es “amenaza alta o crítica (>=3) => cuarentena si está activada”.
        if ($maxthreatlevel >= 3 && get_config('local_fileanalyzer', 'autoquarantine')) {
            $this->quarantine_file($record, $file);
        }

        // 8) Post-acciones: notificación por email (solo cuando el estado final es malware).
        if ($worststatus === 'malware' && get_config('local_fileanalyzer', 'notification_enabled')) {
            $this->send_threat_notification($record);
        }

        return $record;
    }

    /**
     * Escaneo por ruta del sistema de archivos.
     *
     * Útil para:
     * - CLI (`cli/scan_path.php`)
     * - tareas ad-hoc
     * - escaneos “manuales” donde no tienes un \stored_file
     *
     * Diferencias con `scan_file()`:
     * - aquí usamos `sha1_file()` como identificador (NO es el contenthash de Moodle)
     * - no aplicamos caché por 1h
     * - no aplicamos filtro por extensiones
     */
    public function scan_file_path(
        string $filepath,
        string $filename,
        string $mimetype,
        int $userid = 0,
        ?int $courseid = null
    ): object {
        global $DB;

        $starttime = microtime(true);
        $contenthash = sha1_file($filepath);
        $filesize = filesize($filepath);

        $allthreats = [];
        $engineresults = [];
        $maxthreatlevel = 0;
        $worststatus = 'clean';

        foreach ($this->get_available_engines() as $engine) {
            try {
                $result = $engine->scan($filepath, $filename, $mimetype);
                $engineresults[] = $result->to_array();
                foreach ($result->threats as $threat) {
                    $allthreats[] = $threat;
                }
                $maxthreatlevel = max($maxthreatlevel, $result->threatlevel);
                if ($result->status === 'malware') {
                    $worststatus = 'malware';
                } else if ($result->status === 'suspicious' && $worststatus !== 'malware') {
                    $worststatus = 'suspicious';
                }
            } catch (\Throwable $e) {
                $engineresults[] = [
                    'engine' => $engine->get_name(),
                    'status' => 'error',
                    'threatlevel' => 0,
                    'threats' => [],
                    'duration' => 0,
                    'metadata' => ['error' => $e->getMessage()],
                ];
            }
        }

        $record = new \stdClass();
        $record->contenthash = $contenthash ?: '';
        $record->filename = $filename;
        $record->filepath = $filepath;
        $record->filesize = $filesize ?: 0;
        $record->mimetype = $mimetype;
        $record->userid = $userid;
        $record->courseid = $courseid;
        $record->status = $worststatus;
        $record->threatlevel = $maxthreatlevel;
        $record->threats_found = json_encode($allthreats);
        $record->scan_engines = json_encode($engineresults);
        $record->quarantined = 0;
        $record->scan_duration = microtime(true) - $starttime;
        $record->timecreated = time();
        $record->timescanned = time();
        $record->id = $DB->insert_record('local_fileanalyzer_scans', $record);

        return $record;
    }

    /**
     * Decide si se debe escanear según la extensión configurada.
     *
     * La config `scan_extensions` es una lista CSV (ej. "pdf,docx,zip").
     * Si está vacía => se escanea todo.
     */
    private function should_scan_extension(string $filename): bool {
        $allowed = get_config('local_fileanalyzer', 'scan_extensions');
        if (empty($allowed)) {
            return true; // Lista vacía => “todo entra”.
        }

        $extensions = array_map('trim', explode(',', strtolower($allowed)));
        $fileext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

        return in_array($fileext, $extensions);
    }

    /**
     * Pone un archivo en cuarentena.
     *
     * Nota importante (modo estudiante):
     * - Esta cuarentena es “administrativa”: guarda evidencia en tabla propia.
     * - Si se pasa el `stored_file`, el plugin intenta borrar el archivo original (para reducir riesgo).
     * - No se guarda el binario en otro sitio (no hay “vault” de cuarentena en este plugin).
     */
    public function quarantine_file(object $scanrecord, ?\stored_file $file = null): void {
        global $DB, $USER;

        $qrecord = new \stdClass();
        $qrecord->scanid = $scanrecord->id;
        $qrecord->contenthash = $scanrecord->contenthash;
        $qrecord->original_component = $file ? $file->get_component() : null;
        $qrecord->original_filearea = $file ? $file->get_filearea() : null;
        $qrecord->original_itemid = $file ? $file->get_itemid() : null;
        $qrecord->original_contextid = $file ? $file->get_contextid() : null;
        $qrecord->quarantined_by = $USER->id ?? 0;
        $qrecord->released = 0;
        $qrecord->timecreated = time();

        $DB->insert_record('local_fileanalyzer_quarantine', $qrecord);

        // Marcamos el scan como “quarantined” para que la UI lo refleje.
        $DB->set_field('local_fileanalyzer_scans', 'quarantined', 1, ['id' => $scanrecord->id]);

        // Si tenemos el stored_file, intentamos borrarlo.
        // Si falla, no rompemos el flujo: lo registramos en debugging para devs.
        if ($file) {
            try {
                $file->delete();
            } catch (\Throwable $e) {
                debugging("FileAnalyzer: Could not delete quarantined file: " . $e->getMessage(), DEBUG_DEVELOPER);
            }
        }

        // Disparamos un evento propio por si otros componentes quieren reaccionar (logs, alertas, etc.).
        $event = \local_fileanalyzer\event\file_quarantined::create([
            'context' => \context_system::instance(),
            'objectid' => $scanrecord->id,
            'other' => [
                'filename' => $scanrecord->filename,
                'contenthash' => $scanrecord->contenthash,
            ],
        ]);
        $event->trigger();
    }

    /**
     * “Libera” un registro de cuarentena.
     *
     * Ojo: esto NO reconstruye el archivo si fue borrado.
     * Simplemente marca `released=1` y desmarca `scans.quarantined`.
     */
    public function release_from_quarantine(int $quarantineid): void {
        global $DB, $USER;

        $qrecord = $DB->get_record('local_fileanalyzer_quarantine', ['id' => $quarantineid], '*', MUST_EXIST);
        $qrecord->released = 1;
        $qrecord->released_by = $USER->id;
        $qrecord->timereleased = time();
        $DB->update_record('local_fileanalyzer_quarantine', $qrecord);

        $DB->set_field('local_fileanalyzer_scans', 'quarantined', 0, ['id' => $qrecord->scanid]);
    }

    /**
     * Envía un email cuando se detecta malware (si la config lo permite).
     *
     * Decisión de diseño:
     * - Se envía a una lista de correos (CSV).
     * - Se usa `email_to_user()` con un “usuario fake” por destinatario.
     */
    private function send_threat_notification(object $scanrecord): void {
        $recipients = get_config('local_fileanalyzer', 'notification_recipients');
        if (empty($recipients)) {
            return;
        }

        $emails = array_map('trim', explode(',', $recipients));
        $subject = get_string('pluginname', 'local_fileanalyzer') . ': ' .
                   get_string('status_malware', 'local_fileanalyzer');

        $threats = json_decode($scanrecord->threats_found, true) ?: [];
        $threatnames = array_map(fn($t) => $t['name'] ?? 'Unknown', $threats);

        $a = new \stdClass();
        $a->filename = $scanrecord->filename;
        $a->threatname = implode(', ', $threatnames);
        $body = get_string('msg_threat_found', 'local_fileanalyzer', $a);
        $body .= "\n\nScan ID: {$scanrecord->id}";
        $body .= "\nFile hash: {$scanrecord->contenthash}";
        $body .= "\nThreat level: {$scanrecord->threatlevel}/4";
        $body .= "\nTime: " . userdate($scanrecord->timescanned);

        $noreply = \core_user::get_noreply_user();

        foreach ($emails as $email) {
            if (!validate_email($email)) {
                continue;
            }
            $fakeuser = new \stdClass();
            $fakeuser->id = -1;
            $fakeuser->email = $email;
            $fakeuser->mailformat = 1;
            $fakeuser->firstname = 'Security';
            $fakeuser->lastname = 'Admin';

            email_to_user($fakeuser, $noreply, $subject, $body);
        }
    }
}
