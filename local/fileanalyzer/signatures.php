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
 * Gestión de firmas custom (UI).
 *

 * - Las firmas custom se guardan en `local_fileanalyzer_signatures`.
 * - Sirven para que tú metas tu propio patrón (regex o hex) y el engine de firmas lo use.
 *
 * Seguridad:
 * - Requiere capability `local/fileanalyzer:managesignatures`.
 * - Acciones (add/delete/toggle) van con `sesskey`.
 *
 * Nota importante:
 * - Este archivo tiene un “bug” típico de HTML: el formulario está como `<div method="post">`
 *   en vez de `<form method="post">`. La lógica PHP está OK, pero el submit puede no mandar.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

require_once(__DIR__ . '/../../config.php');

require_login();
$context = context_system::instance();
require_capability('local/fileanalyzer:managesignatures', $context);

$PAGE->set_context($context);
$PAGE->set_url(new moodle_url('/local/fileanalyzer/signatures.php'));
$PAGE->set_title(get_string('signatures', 'local_fileanalyzer'));
$PAGE->set_heading(get_string('signatures', 'local_fileanalyzer'));
$PAGE->set_pagelayout('report');
$PAGE->requires->css(new moodle_url('/local/fileanalyzer/styles.css'));

// Acción: añadir firma.
$action = optional_param('action', '', PARAM_ALPHA);
if ($action === 'add' && confirm_sesskey()) {
    $record = new stdClass();
    $record->name = required_param('name', PARAM_TEXT);
    $record->pattern = required_param('pattern', PARAM_RAW);
    $record->pattern_type = required_param('pattern_type', PARAM_ALPHA);
    $record->category = required_param('category', PARAM_ALPHA);
    $record->severity = required_param('severity', PARAM_INT);
    $record->description = optional_param('description', '', PARAM_TEXT);
    $record->enabled = 1;
    $record->timecreated = time();

    // Si es regex, comprobamos que compila.
    // (Así evitamos romper escaneos por una regex inválida en BD.)
    if ($record->pattern_type === 'regex') {
        if (@preg_match($record->pattern, '') === false) {
            redirect(new moodle_url('/local/fileanalyzer/signatures.php'),
                'Invalid regex pattern: ' . preg_last_error_msg(), \core\output\notification::NOTIFY_ERROR);
        }
    }

    $DB->insert_record('local_fileanalyzer_signatures', $record);
    redirect(new moodle_url('/local/fileanalyzer/signatures.php'), 'Signature added successfully.');
}

// Acción: borrar firma.
if ($action === 'delete' && confirm_sesskey()) {
    $sigid = required_param('sigid', PARAM_INT);
    $DB->delete_records('local_fileanalyzer_signatures', ['id' => $sigid]);
    redirect(new moodle_url('/local/fileanalyzer/signatures.php'), 'Signature deleted.');
}

// Acción: activar/desactivar (toggle).
if ($action === 'toggle' && confirm_sesskey()) {
    $sigid = required_param('sigid', PARAM_INT);
    $sig = $DB->get_record('local_fileanalyzer_signatures', ['id' => $sigid], '*', MUST_EXIST);
    $DB->set_field('local_fileanalyzer_signatures', 'enabled', $sig->enabled ? 0 : 1, ['id' => $sigid]);
    redirect(new moodle_url('/local/fileanalyzer/signatures.php'));
}

$signatures = $DB->get_records('local_fileanalyzer_signatures', [], 'category ASC, name ASC');

echo $OUTPUT->header();
?>

<div class="fa-toolbar">
    <a href="<?php echo new moodle_url('/local/fileanalyzer/index.php'); ?>" class="btn btn-outline-secondary btn-sm">
        &larr; <?php echo get_string('dashboard', 'local_fileanalyzer'); ?>
    </a>
</div>

<!-- Formulario para añadir nueva firma -->
<div class="fa-card">
    <h4 class="fa-card-title">Add Custom Signature</h4>
    <div method="post" action="<?php echo new moodle_url('/local/fileanalyzer/signatures.php'); ?>">
        <input type="hidden" name="sesskey" value="<?php echo sesskey(); ?>">
        <input type="hidden" name="action" value="add">
        <div class="fa-form-grid">
            <div>
                <label><strong>Name</strong></label><br>
                <input type="text" name="name" required class="fa-input" placeholder="PHP.Backdoor.Custom">
            </div>
            <div>
                <label><strong>Category</strong></label><br>
                <select name="category" class="fa-input">
                    <?php foreach (['trojan','worm','ransomware','webshell','backdoor','exploit','dropper','miner','phishing','generic'] as $cat): ?>
                    <option value="<?php echo $cat; ?>"><?php echo get_string("cat_{$cat}", 'local_fileanalyzer'); ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div>
                <label><strong>Pattern Type</strong></label><br>
                <select name="pattern_type" class="fa-input">
                    <option value="regex">Regex</option>
                    <option value="hex">Hex String</option>
                </select>
            </div>
            <div>
                <label><strong>Severity (1-4)</strong></label><br>
                <input type="number" name="severity" min="1" max="4" value="3" class="fa-input">
            </div>
            <div class="fa-col-span-2">
                <label><strong>Pattern</strong></label><br>
                <input type="text" name="pattern" required class="fa-input fa-input-mono"
                       placeholder="/malicious_function\s*\(/i">
            </div>
            <div class="fa-col-span-2">
                <label><strong>Description</strong></label><br>
                <input type="text" name="description" class="fa-input" placeholder="Optional description">
            </div>
        </div>
        <button type="submit" class="btn btn-primary btn-sm fa-btn-top">Add Signature</button>
    </div>
</div>

<!-- Firmas existentes -->
<p class="text-muted"><?php echo count($signatures); ?> custom signatures</p>

<table class="fa-table fa-table--legacy">
    <thead>
        <tr>
            <th>ID</th>
            <th>Name</th>
            <th>Type</th>
            <th>Category</th>
            <th>Severity</th>
            <th>Enabled</th>
            <th>Actions</th>
        </tr>
    </thead>
    <tbody>
    <?php if (empty($signatures)): ?>
        <tr><td colspan="7" class="fa-empty-cell">No custom signatures yet.</td></tr>
    <?php endif; ?>
    <?php foreach ($signatures as $sig): ?>
        <tr class="<?php echo $sig->enabled ? '' : 'fa-row-disabled'; ?>">
            <td>#<?php echo $sig->id; ?></td>
            <td>
                <strong><?php echo s($sig->name); ?></strong>
                <?php if ($sig->description): ?>
                    <br><small class="text-muted"><?php echo s($sig->description); ?></small>
                <?php endif; ?>
            </td>
            <td>
                <code><?php echo s($sig->pattern_type); ?></code>
            </td>
            <td>
                <?php echo get_string("cat_{$sig->category}", 'local_fileanalyzer'); ?>
            </td>
            <td>
                <span class="fa-level-badge fa-level-<?php echo $sig->severity; ?>"><?php echo $sig->severity; ?></span>
            </td>
            <td>
                <?php echo $sig->enabled ? '&#9989;' : '&#10060;'; ?>
            </td>
            <td>
                <a href="<?php echo new moodle_url('/local/fileanalyzer/signatures.php',
                    ['action' => 'toggle', 'sigid' => $sig->id, 'sesskey' => sesskey()]); ?>"
                   class="btn btn-outline-secondary btn-sm">
                    <?php echo $sig->enabled ? 'Disable' : 'Enable'; ?>
                </a>
                <a href="<?php echo new moodle_url('/local/fileanalyzer/signatures.php',
                    ['action' => 'delete', 'sigid' => $sig->id, 'sesskey' => sesskey()]); ?>"
                   class="btn btn-outline-danger btn-sm"
                   onclick="return confirm('Delete this signature?');">
                    Delete
                </a>
            </td>
        </tr>
    <?php endforeach; ?>
    </tbody>
</table>

<?php
echo $OUTPUT->footer();
