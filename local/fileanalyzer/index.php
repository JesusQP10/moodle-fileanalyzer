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
 * Dashboard de seguridad (pantalla principal).
 *
 * - Aquí NO se escanea nada.
 * - Solo leemos datos de BD (`local_fileanalyzer_scans` y `local_fileanalyzer_quarantine`)
 *   y los pintamos en formato “bonito” (cards + tablas).
 *
 * Seguridad:
 * - Requiere login y la capability `local/fileanalyzer:viewreports`.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

require_once(__DIR__ . '/../../config.php');

require_login();

$context = context_system::instance();
require_capability('local/fileanalyzer:viewreports', $context);

$PAGE->set_context($context);
$PAGE->set_url(new moodle_url('/local/fileanalyzer/index.php'));
$PAGE->set_title(get_string('dashboard', 'local_fileanalyzer'));
$PAGE->set_heading(get_string('dashboard', 'local_fileanalyzer'));
$PAGE->set_pagelayout('report');
$PAGE->requires->css(new moodle_url('/local/fileanalyzer/styles.css'));

// Estadísticas básicas para las tarjetas del dashboard.
$now = time();
$todaystart = mktime(0, 0, 0);
$weekstart = $now - (7 * 86400);

$stats = new stdClass();
$stats->total_scans = $DB->count_records('local_fileanalyzer_scans');
$stats->clean_files = $DB->count_records('local_fileanalyzer_scans', ['status' => 'clean']);
$stats->threats = $DB->count_records_select('local_fileanalyzer_scans', "status IN ('malware', 'suspicious')");
$stats->malware = $DB->count_records('local_fileanalyzer_scans', ['status' => 'malware']);
$stats->suspicious = $DB->count_records('local_fileanalyzer_scans', ['status' => 'suspicious']);
$stats->quarantined = $DB->count_records('local_fileanalyzer_quarantine', ['released' => 0]);
$stats->pending = $DB->count_records('local_fileanalyzer_scans', ['status' => 'pending']);
$stats->scans_today = $DB->count_records_select('local_fileanalyzer_scans', 'timescanned >= :t', ['t' => $todaystart]);
$stats->threats_week = $DB->count_records_select(
    'local_fileanalyzer_scans',
    "status IN ('malware', 'suspicious') AND timescanned >= :w",
    ['w' => $weekstart]
);

// Amenazas recientes: se filtra por status malware/suspicious.
$recentthreats = $DB->get_records_select(
    'local_fileanalyzer_scans',
    "status IN ('malware', 'suspicious')",
    [],
    'timescanned DESC',
    '*',
    0,
    10
);

// Escaneos recientes (de cualquier estado).
$recentscans = $DB->get_records_select(
    'local_fileanalyzer_scans',
    '1=1',
    [],
    'timescanned DESC',
    '*',
    0,
    20
);

// Agrupación de amenazas por categoría (ocurrencias en `threats_found`).
$threatsbycategory = [];
foreach ($recentthreats as $t) {
    $found = json_decode($t->threats_found, true) ?: [];
    foreach ($found as $threat) {
        $cat = $threat['category'] ?? 'generic';
        if (!isset($threatsbycategory[$cat])) {
            $threatsbycategory[$cat] = 0;
        }
        $threatsbycategory[$cat]++;
    }
}

// Engines disponibles (para mostrar “qué está activo” según configuración y entorno).
$scanner = new \local_fileanalyzer\scanner();
$engines = $scanner->get_available_engines();

echo $OUTPUT->header();
?>

<div class="fa-nav">
    <a href="<?php echo new moodle_url('/local/fileanalyzer/index.php'); ?>" class="active">
        &#128202; <?php echo get_string('dashboard', 'local_fileanalyzer'); ?>
    </a>
    <a href="<?php echo new moodle_url('/local/fileanalyzer/scans.php'); ?>">
        &#128269; <?php echo get_string('scanresults', 'local_fileanalyzer'); ?>
    </a>
    <a href="<?php echo new moodle_url('/local/fileanalyzer/quarantine.php'); ?>">
        &#128274; <?php echo get_string('quarantine', 'local_fileanalyzer'); ?>
    </a>
    <?php if (has_capability('local/fileanalyzer:managesignatures', $context)): ?>
    <a href="<?php echo new moodle_url('/local/fileanalyzer/signatures.php'); ?>">
        &#128295; <?php echo get_string('signatures', 'local_fileanalyzer'); ?>
    </a>
    <?php endif; ?>
</div>

<!-- Engines activos -->
<div class="fa-engines-bar">
    <strong class="fa-engines-label">Engines:</strong>
    <?php
    $allengines = ['signature', 'heuristic', 'entropy', 'clamav', 'virustotal'];
    $activeenames = array_map(fn($e) => $e->get_name(), $engines);
    foreach ($allengines as $ename):
        $active = in_array($ename, $activeenames);
    ?>
    <span class="fa-engine-pill">
        <span class="dot <?php echo $active ? 'active' : 'inactive'; ?>"></span>
        <?php echo get_string("engine_{$ename}", 'local_fileanalyzer'); ?>
    </span>
    <?php endforeach; ?>
</div>

<!-- Grid de estadísticas -->
<div class="fa-stats-grid">
    <div class="fa-stat-card info">
        <div class="fa-stat-value"><?php echo $stats->total_scans; ?></div>
        <div class="fa-stat-label"><?php echo get_string('totalscans', 'local_fileanalyzer'); ?></div>
    </div>
    <div class="fa-stat-card success">
        <div class="fa-stat-value"><?php echo $stats->clean_files; ?></div>
        <div class="fa-stat-label"><?php echo get_string('cleanfiles', 'local_fileanalyzer'); ?></div>
    </div>
    <div class="fa-stat-card danger">
        <div class="fa-stat-value"><?php echo $stats->threats; ?></div>
        <div class="fa-stat-label"><?php echo get_string('threatsdetected', 'local_fileanalyzer'); ?></div>
    </div>
    <div class="fa-stat-card warning">
        <div class="fa-stat-value"><?php echo $stats->quarantined; ?></div>
        <div class="fa-stat-label"><?php echo get_string('quarantinedfiles', 'local_fileanalyzer'); ?></div>
    </div>
    <div class="fa-stat-card info">
        <div class="fa-stat-value"><?php echo $stats->scans_today; ?></div>
        <div class="fa-stat-label"><?php echo get_string('scanstoday', 'local_fileanalyzer'); ?></div>
    </div>
    <div class="fa-stat-card danger">
        <div class="fa-stat-value"><?php echo $stats->threats_week; ?></div>
        <div class="fa-stat-label"><?php echo get_string('threatsthisweek', 'local_fileanalyzer'); ?></div>
    </div>
</div>

<!-- Amenazas por categoría -->
<?php if (!empty($threatsbycategory)): ?>
<div class="fa-section">
    <h3><?php echo get_string('threatsbytype', 'local_fileanalyzer'); ?></h3>
    <div class="fa-category-grid">
        <?php foreach ($threatsbycategory as $cat => $count): ?>
        <div class="fa-category-item">
            <span><?php echo get_string("cat_{$cat}", 'local_fileanalyzer'); ?></span>
            <span class="count"><?php echo $count; ?></span>
        </div>
        <?php endforeach; ?>
    </div>
</div>
<?php endif; ?>

<!-- Amenazas recientes -->
<div class="fa-section">
    <h3><?php echo get_string('recentthreats', 'local_fileanalyzer'); ?></h3>
    <?php if (empty($recentthreats)): ?>
        <p class="text-muted"><?php echo get_string('msg_no_threats', 'local_fileanalyzer'); ?></p>
    <?php else: ?>
    <table class="fa-table">
        <thead>
            <tr>
                <th>ID</th>
                <th><?php echo get_string('report_file', 'local_fileanalyzer'); ?></th>
                <th>Status</th>
                <th>Level</th>
                <th><?php echo get_string('report_threats', 'local_fileanalyzer'); ?></th>
                <th><?php echo get_string('report_uploadedby', 'local_fileanalyzer'); ?></th>
                <th><?php echo get_string('report_scandate', 'local_fileanalyzer'); ?></th>
                <th></th>
            </tr>
        </thead>
        <tbody>
        <?php foreach ($recentthreats as $scan):
            $threats = json_decode($scan->threats_found, true) ?: [];
            $threatnames = array_map(fn($t) => $t['name'] ?? '?', array_slice($threats, 0, 3));
            $uploader = '';
            if ($scan->userid > 0) {
                $u = $DB->get_record('user', ['id' => $scan->userid], 'firstname, lastname');
                if ($u) $uploader = fullname($u);
            }
        ?>
            <tr>
                <td>#<?php echo $scan->id; ?></td>
                <td title="<?php echo s($scan->filename); ?>">
                    <?php echo s(strlen($scan->filename) > 40 ? substr($scan->filename, 0, 37) . '...' : $scan->filename); ?>
                </td>
                <td><span class="fa-threat-badge <?php echo $scan->status; ?>"><?php echo ucfirst($scan->status); ?></span></td>
                <td><span class="fa-level-badge fa-level-<?php echo $scan->threatlevel; ?>"><?php echo $scan->threatlevel; ?></span></td>
                <td><?php echo s(implode(', ', $threatnames)); ?></td>
                <td><?php echo s($uploader); ?></td>
                <td><?php echo userdate($scan->timescanned ?? $scan->timecreated, '%d/%m/%Y %H:%M'); ?></td>
                <td>
                    <a href="<?php echo new moodle_url('/local/fileanalyzer/detail.php', ['id' => $scan->id]); ?>">
                        <?php echo get_string('action_viewdetails', 'local_fileanalyzer'); ?>
                    </a>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php endif; ?>
</div>

<!-- Escaneos recientes -->
<div class="fa-section">
    <h3><?php echo get_string('scanresults', 'local_fileanalyzer'); ?> (<?php echo get_string('scanstoday', 'local_fileanalyzer'); ?>)</h3>
    <table class="fa-table">
        <thead>
            <tr>
                <th>ID</th>
                <th><?php echo get_string('report_file', 'local_fileanalyzer'); ?></th>
                <th>MIME</th>
                <th>Size</th>
                <th>Status</th>
                <th>Level</th>
                <th>Duration</th>
                <th><?php echo get_string('report_scandate', 'local_fileanalyzer'); ?></th>
                <th></th>
            </tr>
        </thead>
        <tbody>
        <?php foreach ($recentscans as $scan): ?>
            <tr>
                <td>#<?php echo $scan->id; ?></td>
                <td title="<?php echo s($scan->filename); ?>">
                    <?php echo s(strlen($scan->filename) > 35 ? substr($scan->filename, 0, 32) . '...' : $scan->filename); ?>
                </td>
                <td><small><?php echo s($scan->mimetype ?? '—'); ?></small></td>
                <td><?php echo display_size($scan->filesize); ?></td>
                <td><span class="fa-threat-badge <?php echo $scan->status; ?>"><?php echo ucfirst($scan->status); ?></span></td>
                <td><span class="fa-level-badge fa-level-<?php echo $scan->threatlevel; ?>"><?php echo $scan->threatlevel; ?></span></td>
                <td><?php echo number_format($scan->scan_duration, 3); ?>s</td>
                <td><?php echo userdate($scan->timescanned ?? $scan->timecreated, '%d/%m/%Y %H:%M'); ?></td>
                <td>
                    <a href="<?php echo new moodle_url('/local/fileanalyzer/detail.php', ['id' => $scan->id]); ?>">
                        &#128269;
                    </a>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <p class="fa-scans-more">
        <a href="<?php echo new moodle_url('/local/fileanalyzer/scans.php'); ?>">
            <?php echo get_string('scanresults', 'local_fileanalyzer'); ?> &rarr;
        </a>
    </p>
</div>

<?php
echo $OUTPUT->footer();
