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
 * Listado de resultados de escaneo (con filtros y paginación).
 *
 * - Esta página sirve para “ver todo” lo que hay en `local_fileanalyzer_scans`.
 * - Permite filtrar por status (clean/suspicious/malware/error).
 *
 * Seguridad:
 * - Requiere login y capability `local/fileanalyzer:viewreports`.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */

require_once(__DIR__ . '/../../config.php');

require_login();
$context = context_system::instance();
require_capability('local/fileanalyzer:viewreports', $context);

$page = optional_param('page', 0, PARAM_INT);
$perpage = optional_param('perpage', 50, PARAM_INT);
$filterstatus = optional_param('status', '', PARAM_ALPHA);

$PAGE->set_context($context);
$PAGE->set_url(new moodle_url('/local/fileanalyzer/scans.php', ['status' => $filterstatus]));
$PAGE->set_title(get_string('scanresults', 'local_fileanalyzer'));
$PAGE->set_heading(get_string('scanresults', 'local_fileanalyzer'));
$PAGE->set_pagelayout('report');
$PAGE->requires->css(new moodle_url('/local/fileanalyzer/styles.css'));

$perpage = max(1, min(200, $perpage)); // Límite para no matar la página con 50000 filas.

$where = '1=1';
$params = [];
if (!empty($filterstatus)) {
    // Filtro por estado (solo si viene un valor).
    $where .= ' AND status = :status';
    $params['status'] = $filterstatus;
}

$total = $DB->count_records_select('local_fileanalyzer_scans', $where, $params);
$total = $DB->count_records_select('local_fileanalyzer_scans', $where, $params);
// Paginación: usamos offset = page * perpage (Moodle paging_bar).
$scans = $DB->get_records_select('local_fileanalyzer_scans', $where, $params,
    'timescanned DESC', '*', $page * $perpage, $perpage);

echo $OUTPUT->header();
?>

<div class="fa-nav">
    <a href="<?php echo new moodle_url('/local/fileanalyzer/index.php'); ?>" class="btn btn-outline-secondary btn-sm">
        &larr; <?php echo get_string('dashboard', 'local_fileanalyzer'); ?>
    </a>
    <a href="<?php echo new moodle_url('/local/fileanalyzer/scans.php'); ?>"
       class="btn btn-sm <?php echo empty($filterstatus) ? 'btn-primary' : 'btn-outline-secondary'; ?>">All</a>
    <?php foreach (['clean', 'suspicious', 'malware', 'error'] as $s): ?>
    <a href="<?php echo new moodle_url('/local/fileanalyzer/scans.php', ['status' => $s]); ?>"
       class="btn btn-sm <?php echo $filterstatus === $s ? 'btn-primary' : 'btn-outline-secondary'; ?>">
        <?php echo ucfirst($s); ?>
    </a>
    <?php endforeach; ?>
</div>

<p class="text-muted"><?php echo $total; ?> results</p>

<table class="fa-table fa-table--legacy">
    <thead>
        <tr>
            <th>ID</th>
            <th>File</th>
            <th>Size</th>
            <th>Status</th>
            <th>Level</th>
            <th>Quarantined</th>
            <th>Duration</th>
            <th>Date</th>
            <th></th>
        </tr>
    </thead>
    <tbody>
    <?php foreach ($scans as $scan): ?>
        <tr>
            <td>#<?php echo $scan->id; ?></td>
            <td title="<?php echo s($scan->filename); ?>">
                <?php echo s(strlen($scan->filename) > 40 ? substr($scan->filename, 0, 37) . '...' : $scan->filename); ?>
            </td>
            <td><?php echo display_size($scan->filesize); ?></td>
            <td>
                <span class="fa-threat-badge <?php echo $scan->status; ?>"><?php echo ucfirst($scan->status); ?></span>
            </td>
            <td>
                <span class="fa-level-badge fa-level-<?php echo $scan->threatlevel; ?>"><?php echo $scan->threatlevel; ?></span>
            </td>
            <td>
                <?php echo $scan->quarantined ? '&#128274;' : '—'; ?>
            </td>
            <td><?php echo number_format($scan->scan_duration, 3); ?>s</td>
            <td>
                <?php echo userdate($scan->timescanned ?? $scan->timecreated, '%d/%m/%Y %H:%M'); ?>
            </td>
            <td>
                <a href="<?php echo new moodle_url('/local/fileanalyzer/detail.php', ['id' => $scan->id]); ?>">&#128269;</a>
            </td>
        </tr>
    <?php endforeach; ?>
    </tbody>
</table>

<?php
$baseurl = new moodle_url('/local/fileanalyzer/scans.php', ['status' => $filterstatus, 'perpage' => $perpage]);
echo $OUTPUT->paging_bar($total, $page, $perpage, $baseurl);
echo $OUTPUT->footer();
