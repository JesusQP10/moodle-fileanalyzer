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
 * Resultado de UN engine (un motor) sobre UN archivo.
 *
 * Da igual si el engine es ClamAV, heurística o VirusTotal: todos devuelven lo mismo:
 * - estado (`clean|suspicious|malware|error`)
 * - nivel (`0..4`)
 * - lista de amenazas (si aplica)
 * - duración y metadatos
 *
 * Esto es clave porque luego `scanner` puede juntar resultados de varios engines sin volverse loco.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class scan_result {

    /** @var string Nombre/id del engine (ej. "clamav", "signature"). */
    public string $engine;

    /** @var string Estado: clean, suspicious, malware, error. */
    public string $status;

    /** @var int Nivel de amenaza 0-4 (0=none, 4=critical). */
    public int $threatlevel;

    /** @var array Lista de amenazas detectadas (estructura tipo array asociativo). */
    public array $threats;

    /** @var float Duración del análisis (segundos). */
    public float $duration;

    /** @var array Metadatos extra del engine (scores, stats, links, etc.). */
    public array $metadata;

    /**
     * Constructor.
     *
     * Se diseña con defaults “seguros”: si un engine no detecta nada,
     * normalmente devolverá clean / 0 / [].
     */
    public function __construct(
        string $engine,
        string $status = 'clean',
        int $threatlevel = 0,
        array $threats = [],
        float $duration = 0.0,
        array $metadata = []
    ) {
        $this->engine = $engine;
        $this->status = $status;
        $this->threatlevel = $threatlevel;
        $this->threats = $threats;
        $this->duration = $duration;
        $this->metadata = $metadata;
    }

    /**
     * Convierte el resultado a array para guardarlo como JSON en BD.
     *
     * (La UI y la API luego lo leen y lo muestran “engine por engine”.)
     */
    public function to_array(): array {
        return [
            'engine' => $this->engine,
            'status' => $this->status,
            'threatlevel' => $this->threatlevel,
            'threats' => $this->threats,
            'duration' => $this->duration,
            'metadata' => $this->metadata,
        ];
    }
}
