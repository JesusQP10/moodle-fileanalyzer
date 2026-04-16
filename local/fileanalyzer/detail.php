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
 * Detalle de un escaneo.
 *
 * - Esta página lee un registro de `local_fileanalyzer_scans` por `id`
 * - Decodifica JSON:
 *   - `threats_found` (amenazas consolidadas)
 *   - `scan_engines` (resultado engine por engine)
 * - Y lo muestra para explicar “por qué salió suspicious/malware”.
 *
 * Seguridad:
 * - Requiere login + capability `local/fileanalyzer:viewreports`.
 * - Acciones sensibles (quarantine/release) van con `sesskey` y capability `managequarantine`.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

require_once(__DIR__ . '/../../config.php');

require_login();
$context = context_system::instance();
require_capability('local/fileanalyzer:viewreports', $context);

$id = required_param('id', PARAM_INT);

$scan = $DB->get_record('local_fileanalyzer_scans', ['id' => $id], '*', MUST_EXIST);

$PAGE->set_context($context);
$PAGE->set_url(new moodle_url('/local/fileanalyzer/detail.php', ['id' => $id]));
$PAGE->set_title(get_string('action_viewdetails', 'local_fileanalyzer') . ' #' . $id);
$PAGE->set_heading(get_string('action_viewdetails', 'local_fileanalyzer') . ' — ' . s($scan->filename));
$PAGE->set_pagelayout('report');
$PAGE->requires->css(new moodle_url('/local/fileanalyzer/styles.css'));

$PAGE->navbar->add(get_string('dashboard', 'local_fileanalyzer'), new moodle_url('/local/fileanalyzer/index.php'));
$PAGE->navbar->add('#' . $id);

$threats = json_decode($scan->threats_found, true) ?: [];
$engines = json_decode($scan->scan_engines, true) ?: [];

$uploader = '';
if ($scan->userid > 0) {
    $user = $DB->get_record(
        'user',
        ['id' => $scan->userid],
        'firstname, lastname, firstnamephonetic, lastnamephonetic, middlename, alternatename, email'
    );
    if ($user) {
        $uploader = fullname($user) . ' (' . $user->email . ')';
    }
}

$quarantine = null;
if ($scan->quarantined) {
    // Buscamos la entrada activa de cuarentena (released=0).
    $quarantine = $DB->get_record('local_fileanalyzer_quarantine', ['scanid' => $scan->id, 'released' => 0]);
}

// Acciones (POST/GET con sesskey):
// - quarantine: pone en cuarentena (marca registros y, si puede, borra stored_file)
// - release: marca la entrada como liberada (no reconstruye el archivo)
$action = optional_param('action', '', PARAM_ALPHA);
if ($action && confirm_sesskey()) {
    if ($action === 'quarantine' && has_capability('local/fileanalyzer:managequarantine', $context)) {
        $scanner = new \local_fileanalyzer\scanner();
        $scanner->quarantine_file($scan);
        redirect(new moodle_url('/local/fileanalyzer/detail.php', ['id' => $id]),
            get_string('msg_quarantined', 'local_fileanalyzer', $scan->filename));
    }
    if ($action === 'release' && has_capability('local/fileanalyzer:managequarantine', $context) && $quarantine) {
        $scanner = new \local_fileanalyzer\scanner();
        $scanner->release_from_quarantine($quarantine->id);
        redirect(new moodle_url('/local/fileanalyzer/detail.php', ['id' => $id]),
            get_string('msg_released', 'local_fileanalyzer', $scan->filename));
    }
}

echo $OUTPUT->header();
?>

<div class="fa-actions">
    <a href="<?php echo new moodle_url('/local/fileanalyzer/index.php'); ?>" class="btn btn-secondary btn-sm">
        &larr; <?php echo get_string('dashboard', 'local_fileanalyzer'); ?>
    </a>
    <?php if (has_capability('local/fileanalyzer:managequarantine', $context)): ?>
        <?php if (!$scan->quarantined): ?>
        <a href="<?php echo new moodle_url('/local/fileanalyzer/detail.php',
            ['id' => $id, 'action' => 'quarantine', 'sesskey' => sesskey()]); ?>"
           class="btn btn-danger btn-sm"
           onclick="return confirm('<?php echo get_string('confirm_quarantine', 'local_fileanalyzer'); ?>');">
            &#128274; <?php echo get_string('action_quarantine', 'local_fileanalyzer'); ?>
        </a>
        <?php elseif ($quarantine): ?>
        <a href="<?php echo new moodle_url('/local/fileanalyzer/detail.php',
            ['id' => $id, 'action' => 'release', 'sesskey' => sesskey()]); ?>"
           class="btn btn-warning btn-sm"
           onclick="return confirm('<?php echo get_string('confirm_release', 'local_fileanalyzer'); ?>');">
            &#128275; <?php echo get_string('action_release', 'local_fileanalyzer'); ?>
        </a>
        <?php endif; ?>
    <?php endif; ?>
</div>

<!-- Información del archivo y resumen del escaneo -->
<div class="fa-detail-grid">
    <div class="fa-detail-card">
        <h4>&#128196; <?php echo get_string('report_file', 'local_fileanalyzer'); ?></h4>
        <div class="fa-detail-row">
            <span class="label">Filename</span>
            <span class="value"><?php echo s($scan->filename); ?></span>
        </div>
        <div class="fa-detail-row">
            <span class="label">MIME Type</span>
            <span class="value"><?php echo s($scan->mimetype ?? '—'); ?></span>
        </div>
        <div class="fa-detail-row">
            <span class="label">Size</span>
            <span class="value"><?php echo display_size($scan->filesize); ?></span>
        </div>
        <div class="fa-detail-row">
            <span class="label">SHA-1 Hash</span>
            <span class="value"><code><?php echo s($scan->contenthash); ?></code></span>
        </div>
        <div class="fa-detail-row">
            <span class="label"><?php echo get_string('report_uploadedby', 'local_fileanalyzer'); ?></span>
            <span class="value"><?php echo s($uploader ?: '—'); ?></span>
        </div>
        <?php if ($scan->courseid): ?>
        <div class="fa-detail-row">
            <span class="label">Course ID</span>
            <span class="value"><?php echo $scan->courseid; ?></span>
        </div>
        <?php endif; ?>
    </div>

    <div class="fa-detail-card">
        <h4>&#128737; <?php echo get_string('report_result', 'local_fileanalyzer'); ?></h4>
        <div class="fa-detail-row">
            <span class="label">Status</span>
            <span class="value">
                <span class="fa-threat-badge <?php echo $scan->status; ?>"><?php echo ucfirst($scan->status); ?></span>
            </span>
        </div>
        <div class="fa-detail-row">
            <span class="label">Threat Level</span>
            <span class="value">
                <span class="fa-level-badge fa-level-<?php echo $scan->threatlevel; ?>"><?php echo $scan->threatlevel; ?></span>
                /4
            </span>
        </div>
        <div class="fa-detail-row">
            <span class="label">Threats Found</span>
            <span class="value"><?php echo count($threats); ?></span>
        </div>
        <div class="fa-detail-row">
            <span class="label">Engines Used</span>
            <span class="value"><?php echo count($engines); ?></span>
        </div>
        <div class="fa-detail-row">
            <span class="label">Scan Duration</span>
            <span class="value"><?php echo number_format($scan->scan_duration, 4); ?>s</span>
        </div>
        <div class="fa-detail-row">
            <span class="label">Quarantined</span>
            <span class="value"><?php echo $scan->quarantined ? '&#128274; Yes' : 'No'; ?></span>
        </div>
        <div class="fa-detail-row">
            <span class="label"><?php echo get_string('report_scandate', 'local_fileanalyzer'); ?></span>
            <span class="value"><?php echo userdate($scan->timescanned ?? $scan->timecreated); ?></span>
        </div>
    </div>
</div>

<!-- Detalle de las amenazas -->
<?php if (!empty($threats)): ?>
<div class="fa-detail-card fa-detail-card--spaced">
    <h4>&#9888;&#65039; <?php echo get_string('report_threats', 'local_fileanalyzer'); ?> (<?php echo count($threats); ?>)</h4>
    <?php foreach ($threats as $t): ?>
    <div class="fa-threat-item">
        <span class="threat-name"><?php echo s($t['name'] ?? 'Unknown'); ?></span>
        <span class="threat-cat">
            [<?php echo s($t['category'] ?? 'generic'); ?>]
            — Severity: <?php echo $t['severity'] ?? 0; ?>/4
            — Source: <?php echo s($t['source'] ?? '?'); ?>
        </span>
        <?php if (!empty($t['detail'])): ?>
            <br><small><?php echo s($t['detail']); ?></small>
        <?php endif; ?>
    </div>
    <?php endforeach; ?>
</div>
<?php endif; ?>

<!-- Resultados por engine -->
<h3 class="fa-section-title">
    &#9881;&#65039; <?php echo get_string('report_engines', 'local_fileanalyzer'); ?>
</h3>
<?php foreach ($engines as $eng): ?>
<div class="fa-engine-result">
    <h5>
        <span>
            <?php
            $ename = $eng['engine'] ?? 'unknown';
            echo get_string("engine_{$ename}", 'local_fileanalyzer');
            ?>
        </span>
        <span class="fa-threat-badge <?php echo $eng['status'] ?? 'clean'; ?>">
            <?php echo ucfirst($eng['status'] ?? 'clean'); ?>
        </span>
    </h5>

    <dl class="fa-engine-meta">
        <dt>Threat Level</dt>
        <dd>
            <span class="fa-level-badge fa-level-<?php echo $eng['threatlevel'] ?? 0; ?>">
                <?php echo $eng['threatlevel'] ?? 0; ?>
            </span>
        </dd>
        <dt>Duration</dt>
        <dd><?php echo number_format($eng['duration'] ?? 0, 4); ?>s</dd>
        <?php if (!empty($eng['metadata'])):
            foreach ($eng['metadata'] as $mk => $mv):
                if (is_array($mv)) {
                    $mv = json_encode($mv);
                }
        ?>
        <dt><?php echo s($mk); ?></dt>
        <dd><?php echo s((string)$mv); ?></dd>
        <?php endforeach; endif; ?>
    </dl>

    <?php if (!empty($eng['threats'])): ?>
    <div class="fa-engine-threats">
        <?php foreach ($eng['threats'] as $et): ?>
        <div class="fa-threat-item">
            <span class="threat-name"><?php echo s($et['name'] ?? '?'); ?></span>
            <span class="threat-cat">[<?php echo s($et['category'] ?? '?'); ?>] sev=<?php echo $et['severity'] ?? 0; ?></span>
            <?php if (!empty($et['detail'])): ?>
                <br><small><?php echo s($et['detail']); ?></small>
            <?php endif; ?>
        </div>
        <?php endforeach; ?>
    </div>
    <?php endif; ?>
</div>
<?php endforeach; ?>

<?php
echo $OUTPUT->footer();
