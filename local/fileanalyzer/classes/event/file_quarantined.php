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

namespace local_fileanalyzer\event;

/**
 * Evento propio: “archivo en cuarentena”.
 *
 * - Moodle tiene un sistema de eventos (logging / triggers).
 * - Cuando ponemos algo en cuarentena, disparamos este evento para que quede rastro
 *   y para que otros componentes puedan engancharse si algún día se amplía el sistema.
 *
 * Nota: este plugin lo dispara en `scanner::quarantine_file()`.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class file_quarantined extends \core\event\base {

    /**
     * Método de inicialización.
     */
    protected function init(): void {
        // CRUD = 'u' porque estamos actualizando el estado/registro (no creando un “file” nuevo).
        $this->data['crud'] = 'u';
        $this->data['edulevel'] = self::LEVEL_OTHER;
        $this->data['objecttable'] = 'local_fileanalyzer_scans';
    }

    /**
     * Devuelve el nombre localizado del evento.
     *
     * @return string
     */
    public static function get_name(): string {
        // Nombre visible del evento (en una versión más pulida, se podría localizar con get_string()).
        return 'Archivo en cuarentena';
    }

    /**
     * Devuelve la descripción de lo ocurrido.
     *
     * @return string
     */
    public function get_description(): string {
        // Descripción humana para logs/auditoría.
        $filename = $this->other['filename'] ?? 'unknown';
        return "The file '{$filename}' was quarantined due to malware detection (scan #{$this->objectid}).";
    }
}
