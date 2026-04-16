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
 * Gestión de cuarentena (UI).
 *
 * - Lista entradas de `local_fileanalyzer_quarantine` unidas con su scan.
 * - Permite:
 *   - **Release**: marcar como liberado (estado)
 *   - **Delete**: borrar el registro de cuarentena (solo la fila)
 *
 * Seguridad:
 * - Requiere capability `local/fileanalyzer:managequarantine`.
 * - Acciones van con `sesskey`.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

require_once(__DIR__ . '/../../config.php');

require_login();
$context = context_system::instance();
require_capability('local/fileanalyzer:managequarantine', $context);

$PAGE->set_context($context);
$PAGE->set_url(new moodle_url('/local/fileanalyzer/quarantine.php'));
$PAGE->set_title(get_string('quarantine', 'local_fileanalyzer'));
$PAGE->set_heading(get_string('quarantine', 'local_fileanalyzer'));
$PAGE->set_pagelayout('report');
$PAGE->requires->css(new moodle_url('/local/fileanalyzer/styles.css'));

// Acciones sensibles: se protegen con `confirm_sesskey()`.
$action = optional_param('action', '', PARAM_ALPHA);
$qid = optional_param('qid', 0, PARAM_INT);
if ($action && $qid && confirm_sesskey()) {
    $scanner = new \local_fileanalyzer\scanner();
    if ($action === 'release') {
        // “Release” = marca released=1 (no reconstruye archivo).
        $scanner->release_from_quarantine($qid);
        redirect(new moodle_url('/local/fileanalyzer/quarantine.php'),
            get_string('msg_released', 'local_fileanalyzer', ''));
    }
    if ($action === 'delete') {
        // “Delete” = borra la fila de cuarentena (NO borra scan).
        $DB->delete_records('local_fileanalyzer_quarantine', ['id' => $qid]);
        redirect(new moodle_url('/local/fileanalyzer/quarantine.php'),
            get_string('msg_deleted', 'local_fileanalyzer'));
    }
}

// Consulta: entradas de cuarentena con info del scan (JOIN).
$sql = "SELECT q.*, s.filename, s.filesize, s.mimetype, s.status, s.threatlevel, s.threats_found
        FROM {local_fileanalyzer_quarantine} q
        JOIN {local_fileanalyzer_scans} s ON s.id = q.scanid
        ORDER BY q.timecreated DESC";
$entries = $DB->get_records_sql($sql);

echo $OUTPUT->header();
?>

<div class="fa-toolbar">
    <a href="<?php echo new moodle_url('/local/fileanalyzer/index.php'); ?>" class="btn btn-outline-secondary btn-sm">
        &larr; <?php echo get_string('dashboard', 'local_fileanalyzer'); ?>
    </a>
</div>

<p class="text-muted"><?php echo count($entries); ?> quarantine entries</p>

<table class="fa-table fa-table--legacy">
    <thead>
        <tr>
            <th>ID</th>
            <th>File</th>
            <th>Size</th>
            <th>Threats</th>
            <th>Level</th>
            <th>Status</th>
            <th>Quarantined</th>
            <th>Actions</th>
        </tr>
    </thead>
    <tbody>
    <?php if (empty($entries)): ?>
        <tr><td colspan="8" class="fa-empty-cell">No quarantined files.</td></tr>
    <?php endif; ?>
    <?php foreach ($entries as $e):
        $threats = json_decode($e->threats_found, true) ?: [];
        $tnames = array_map(fn($t) => $t['name'] ?? '?', array_slice($threats, 0, 2));
    ?>
        <tr>
            <td>#<?php echo $e->id; ?></td>
            <td>
                <a href="<?php echo new moodle_url('/local/fileanalyzer/detail.php', ['id' => $e->scanid]); ?>">
                    <?php echo s($e->filename); ?>
                </a>
            </td>
            <td><?php echo display_size($e->filesize); ?></td>
            <td class="fa-text-small">
                <?php echo s(implode(', ', $tnames)); ?>
            </td>
            <td>
                <span class="fa-level-badge fa-level-<?php echo $e->threatlevel; ?>"><?php echo $e->threatlevel; ?></span>
            </td>
            <td>
                <?php if ($e->released): ?>
                    <span class="fa-text-success">Released</span>
                <?php else: ?>
                    <span class="fa-text-danger">&#128274; Quarantined</span>
                <?php endif; ?>
            </td>
            <td>
                <?php echo userdate($e->timecreated, '%d/%m/%Y %H:%M'); ?>
            </td>
            <td>
                <?php if (!$e->released): ?>
                <a href="<?php echo new moodle_url('/local/fileanalyzer/quarantine.php',
                    ['action' => 'release', 'qid' => $e->id, 'sesskey' => sesskey()]); ?>"
                   class="btn btn-warning btn-sm"
                   onclick="return confirm('<?php echo get_string('confirm_release', 'local_fileanalyzer'); ?>');">
                    Release
                </a>
                <?php endif; ?>
                <a href="<?php echo new moodle_url('/local/fileanalyzer/quarantine.php',
                    ['action' => 'delete', 'qid' => $e->id, 'sesskey' => sesskey()]); ?>"
                   class="btn btn-danger btn-sm"
                   onclick="return confirm('<?php echo get_string('confirm_delete', 'local_fileanalyzer'); ?>');">
                    Delete
                </a>
            </td>
        </tr>
    <?php endforeach; ?>
    </tbody>
</table>

<?php
echo $OUTPUT->footer();
