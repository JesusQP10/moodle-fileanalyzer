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

namespace local_fileanalyzer\engine;

use local_fileanalyzer\scan_result;

/**
 * Interfaz que TODOS los engines deben implementar.
 *
 * - Un engine es una “caja negra” que recibe un archivo (ruta + nombre + mimetype)
 *   y devuelve un `scan_result`.
 * - Gracias a esta interfaz, `scanner` puede ejecutar engines distintos sin saber
 *   cómo funciona cada uno por dentro.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
interface scan_engine_interface {

    /**
     * Identificador único del engine (ej. "clamav", "entropy").
     *
     * Se usa para:
     * - indexar engines
     * - guardar resultados “engine por engine” en JSON
     */
    public function get_name(): string;

    /**
     * Indica si el engine está habilitado y listo para ejecutarse.
     *
     * Ejemplos de checks típicos:
     * - setting habilitado = true
     * - binario existe y es ejecutable (ClamAV)
     * - API key configurada (VirusTotal)
     */
    public function is_available(): bool;

    /**
     * Analiza un archivo y devuelve un resultado estándar (`scan_result`).
     *
     * @param string $filepath Ruta completa del archivo en disco (temporal o real).
     * @param string $filename Nombre original (sirve para heurísticas por extensión).
     * @param string $mimetype MIME detectado (sirve para inconsistencias).
     */
    public function scan(string $filepath, string $filename, string $mimetype): scan_result;
}
