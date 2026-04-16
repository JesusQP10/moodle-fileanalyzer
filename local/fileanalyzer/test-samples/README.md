# Samples de prueba (inofensivos)

Estos archivos están diseñados para **probar que el plugin detecta patrones** sin incluir malware real.

- No contienen payloads ejecutables.
- Solo incluyen texto/strings que coinciden con firmas o heurísticas.

## Cómo probar (CLI)

Desde la raíz de Moodle, ejecutar:

```bash
php local/fileanalyzer/cli/scan_path.php --path="/ruta/absoluta/a/local/fileanalyzer/test-samples/benign-webshell-strings.txt" --mimetype="text/plain"
php local/fileanalyzer/cli/scan_path.php --path="/ruta/absoluta/a/local/fileanalyzer/test-samples/benign-phishing-form.html" --mimetype="text/html"
php local/fileanalyzer/cli/scan_path.php --path="/ruta/absoluta/a/local/fileanalyzer/test-samples/benign-obfuscation-snippet.php" --filename="benign-obfuscation-snippet.php" --mimetype="text/plain"
```

Luego entrar a la UI del plugin:
- **Panel**: `Administración del sitio → Informes → Panel de Seguridad (File Analyzer)`
- **Resultados**: `Resultados de Escaneo`

## Qué esperar

- `benign-webshell-strings.txt`: debería marcar algo por **Signature** y/o **Heuristic**.
- `benign-phishing-form.html`: debería marcar algo por firma HTML phishing.
- `benign-obfuscation-snippet.php`: debería marcar algo por base64/concatenación (heurística) o firmas (si aplica).

