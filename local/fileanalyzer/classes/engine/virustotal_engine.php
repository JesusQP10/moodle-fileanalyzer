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
 * Engine VirusTotal (consulta por reputación del hash).
 *
 * - VirusTotal es un agregador: muchos antivirus analizan muestras.
 * - Aquí NO subimos el archivo: calculamos SHA-256 y consultamos `/files/<sha256>`.
 *
 * Privacidad:
 * - Enviamos solo el hash, pero aun así es buena idea revisar políticas de la empresa/centro.
 *
 * Trade-off (compromiso):
 * - Muy útil para saber si “ya es conocido”.
 * - Si el hash es nuevo (404), no te aporta detección.
 *
 * @package    local_fileanalyzer
 * @copyright  2026 FileAnalyzer Security Plugin
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 o posterior
 */
class virustotal_engine implements scan_engine_interface {

    /** @var string Base URL de la API (endpoint de consulta por hash). */
    private const API_URL = 'https://www.virustotal.com/api/v3/files/';

    /**
     * @inheritDoc
     */
    public function get_name(): string {
        return 'virustotal';
    }

    /**
     * @inheritDoc
     */
    public function is_available(): bool {
        if (!get_config('local_fileanalyzer', 'virustotal_enabled')) {
            return false;
        }
        $apikey = get_config('local_fileanalyzer', 'virustotal_apikey');
        return !empty($apikey);
    }

    /**
     * @inheritDoc
     */
    public function scan(string $filepath, string $filename, string $mimetype): scan_result {
        $starttime = microtime(true);

        $apikey = get_config('local_fileanalyzer', 'virustotal_apikey');
        if (empty($apikey)) {
            return new scan_result(
                $this->get_name(),
                'error',
                0,
                [],
                microtime(true) - $starttime,
                ['error' => 'API key de VirusTotal no configurada']
            );
        }

        // 1) Calculamos SHA-256 (VT usa SHA-256 como identificador principal).
        $hash = hash_file('sha256', $filepath);
        if ($hash === false) {
            return new scan_result(
                $this->get_name(),
                'error',
                0,
                [],
                microtime(true) - $starttime,
                ['error' => 'Could not calculate file hash']
            );
        }

        // 2) Consultamos por hash (sin upload de contenido).
        $url = self::API_URL . $hash;

        $curl = new \curl();
        $curl->setHeader([
            'x-apikey: ' . $apikey,
            'Accept: application/json',
        ]);

        $response = $curl->get($url);
        $httpcode = $curl->get_info()['http_code'] ?? 0;
        $duration = microtime(true) - $starttime;

        // 404 = el hash no existe en VT => lo tratamos como “clean” (desconocido, no detectado).
        if ($httpcode === 404) {
            return new scan_result(
                $this->get_name(),
                'clean',
                0,
                [],
                $duration,
                ['vt_status' => 'not_found', 'hash' => $hash, 'note' => 'File hash not in VirusTotal database']
            );
        }

        if ($httpcode !== 200) {
            return new scan_result(
                $this->get_name(),
                'error',
                0,
                [],
                $duration,
                ['error' => "VirusTotal API returned HTTP {$httpcode}", 'hash' => $hash]
            );
        }

        $data = json_decode($response, true);
        if (json_last_error() !== JSON_ERROR_NONE || !isset($data['data']['attributes'])) {
            return new scan_result(
                $this->get_name(),
                'error',
                0,
                [],
                $duration,
                ['error' => 'Could not parse VirusTotal response']
            );
        }

        $attrs = $data['data']['attributes'];
        $stats = $attrs['last_analysis_stats'] ?? [];
        $malicious = $stats['malicious'] ?? 0;
        $suspicious = $stats['suspicious'] ?? 0;
        $total = array_sum($stats);

        // 3) Recolectamos algunos nombres de detecciones (máximo 10) para mostrar en UI.
        $threats = [];
        $detections = [];
        $results = $attrs['last_analysis_results'] ?? [];
        foreach ($results as $enginename => $engineresult) {
            if (in_array($engineresult['category'] ?? '', ['malicious', 'suspicious'])) {
                $detections[] = $enginename . ': ' . ($engineresult['result'] ?? 'detected');
            }
        }

        // 4) Regla de severidad basada en conteos.
        // Esto es un criterio simple: cuantas más detecciones, más grave.
        // (Se puede ajustar según políticas internas.)
        if ($malicious === 0 && $suspicious === 0) {
            $status = 'clean';
            $threatlevel = 0;
        } else if ($malicious >= 10) {
            $status = 'malware';
            $threatlevel = 4;
            $threats[] = [
                'name' => 'VirusTotal.MultiEngine',
                'category' => 'generic',
                'severity' => 4,
                'source' => 'virustotal',
                'detail' => "{$malicious}/{$total} engines flagged this file",
            ];
        } else if ($malicious >= 3) {
            $status = 'malware';
            $threatlevel = 3;
            $threats[] = [
                'name' => 'VirusTotal.Detection',
                'category' => 'generic',
                'severity' => 3,
                'source' => 'virustotal',
                'detail' => "{$malicious}/{$total} engines flagged this file",
            ];
        } else if ($malicious >= 1 || $suspicious >= 2) {
            $status = 'suspicious';
            $threatlevel = 2;
            $threats[] = [
                'name' => 'VirusTotal.LowDetection',
                'category' => 'generic',
                'severity' => 2,
                'source' => 'virustotal',
                'detail' => "{$malicious} malicious, {$suspicious} suspicious out of {$total}",
            ];
        } else {
            $status = 'suspicious';
            $threatlevel = 1;
        }

        return new scan_result(
            $this->get_name(),
            $status,
            $threatlevel,
            $threats,
            $duration,
            [
                'hash' => $hash,
                'vt_stats' => $stats,
                'detections' => array_slice($detections, 0, 10),
                'vt_link' => "https://www.virustotal.com/gui/file/{$hash}",
            ]
        );
    }
}
