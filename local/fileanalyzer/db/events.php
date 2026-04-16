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
 * Registro de observadores de eventos (Moodle events).
 *
 * - Aquí declaramos “a qué eventos nos suscribimos” y qué callback ejecutar.
 * - Es el puente entre “Moodle dispara un evento” y “nuestro observer hace scan”.
 *
 * Nota:
 * - `priority` alto (9999) para ejecutar tarde, cuando el archivo ya existe.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

defined('MOODLE_INTERNAL') || die();

$observers = [
    [
        'eventname' => '\core\event\draft_file_added',
        'callback'  => '\local_fileanalyzer\observer::file_uploaded',
        'priority'  => 9999,
    ],
    [
        'eventname' => '\core\event\assessable_uploaded',
        'callback'  => '\local_fileanalyzer\observer::assessable_uploaded',
        'priority'  => 9999,
    ],
];
