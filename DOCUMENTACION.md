# File Analyzer (Moodle) — Documentación 
**Qué es**: `local_fileanalyzer` (plugin local de Moodle)  
**Versión**: 1.0.0 (`$plugin->version = 2026041300`)  
**Requisitos**: Moodle \(≥ 2024100700\) · PHP 8.1+  
**Licencia**: GNU GPL v3 o posterior  


---

## Índice

- 1. [Resumen](#1-resumen)
- 2. [Objetivo y alcance](#2-objetivo-y-alcance)
- 3. [Arquitectura de alto nivel](#3-arquitectura-de-alto-nivel)
  - 3.1. [Flujo end-to-end](#31-flujo-end-to-end)
  - 3.2. [Taxonomía: estado y nivel de amenaza](#32-taxonomía-estado-y-nivel-de-amenaza)
- 4. [Instalación](#4-instalación)
- 5. [Configuración](#5-configuración)
- 6. [Modelo de datos (Base de datos)](#6-modelo-de-datos-base-de-datos)
- 7. [Capacidades (roles/permisos)](#7-capacidades-rolespermisos)
- 8. [Eventos y observadores](#8-eventos-y-observadores)
- 9. [Orquestador de escaneo: `scanner`](#9-orquestador-de-escaneo-scanner)
  - 9.1. [Selección de engines](#91-selección-de-engines)
  - 9.2. [Escaneo al subir (`scan_file`)](#92-escaneo-al-subir-scan_file)
  - 9.3. [Escaneo por ruta (`scan_file_path`)](#93-escaneo-por-ruta-scan_file_path)
  - 9.4. [Cuarentena y notificaciones](#94-cuarentena-y-notificaciones)
- 10. [Engines de escaneo](#10-engines-de-escaneo)
  - 10.1. [`scan_engine_interface`](#101-scan_engine_interface)
  - 10.2. [`signature_engine` (firmas)](#102-signature_engine-firmas)
  - 10.3. [`heuristic_engine` (heurística)](#103-heuristic_engine-heurística)
  - 10.4. [`entropy_engine` (entropía)](#104-entropy_engine-entropía)
  - 10.5. [`clamav_engine` (ClamAV)](#105-clamav_engine-clamav)
  - 10.6. [`virustotal_engine` (VirusTotal hash lookup)](#106-virustotal_engine-virustotal-hash-lookup)
- 11. [Tareas programadas y ad-hoc](#11-tareas-programadas-y-ad-hoc)
- 12. [API externa (AJAX): `external`](#12-api-externa-ajax-external)
- 13. [Interfaz de administración (UI)](#13-interfaz-de-administración-ui)
  - 13.1. [Dashboard (`index.php`)](#131-dashboard-indexphp)
  - 13.2. [Listado de escaneos (`scans.php`)](#132-listado-de-escaneos-scansphp)
  - 13.3. [Detalle (`detail.php`)](#133-detalle-detailphp)
  - 13.4. [Cuarentena (`quarantine.php`)](#134-cuarentena-quarantinephp)
  - 13.5. [Firmas custom (`signatures.php`)](#135-firmas-custom-signaturesphp)
- 14. [Privacidad (GDPR)](#14-privacidad-gdpr)
- 15. [Localización (idiomas)](#15-localización-idiomas)
- 16. [Puntos de extensión y mantenimiento](#16-puntos-de-extensión-y-mantenimiento)

---

## 1. Resumen

`local_fileanalyzer` es un plugin de seguridad para Moodle que **revisa los archivos que la gente sube** (por ejemplo tareas, recursos, adjuntos) usando varios “motores” de análisis: firmas, heurística, entropía, ClamAV y VirusTotal (por hash).

Lo que hace el plugin, en pocas palabras:
- **Escanea** el archivo.
- **Guarda un registro** del resultado en su propia base de datos.
- Si se activa, puede **poner en cuarentena** lo que parezca peligroso y **avisar por email** si encuentra malware.

---

## 2. Objetivo y alcance

- **Objetivo**: bajar el riesgo de que se cuelen archivos maliciosos en Moodle (webshells, backdoors, ejecutables camuflados, macros maliciosas, HTML de phishing, etc.).
- **Qué sí cubre**:
  - **Escaneo automático** cuando alguien sube un archivo.
  - **Escaneo nocturno por lotes** para cubrir casos donde no se escaneó por algún motivo.
  - **Historial y pantallas de administración** para ver resultados y tomar acciones.
- **Qué NO cubre**:
  - **VirusTotal no sube el archivo**: solo consulta reputación por **hash SHA-256**.
  - “Liberar” desde cuarentena **solo cambia el estado** del registro. Si el archivo físico se borró, **no lo reconstruye** (porque Moodle guarda archivos como `stored_file` y aquí no se re-crea).

---

## 3. Arquitectura de alto nivel

### 3.1. Flujo end-to-end

Es como una cadena de pasos “cuando alguien sube un archivo”.

1. **Moodle dispara eventos** al subir archivos:
   - `\core\event\draft_file_added`
   - `\core\event\assessable_uploaded`
2. El plugin “escucha” esos eventos (observadores en `db/events.php`) y llama:
   - `\local_fileanalyzer\observer::file_uploaded()`
   - `\local_fileanalyzer\observer::assessable_uploaded()`
3. El observador crea/usa el “orquestador”:
   - `\local_fileanalyzer\scanner`
4. `scanner` hace el trabajo pesado:
   - aplica filtros (tamaño máximo, extensiones, caché por hash reciente),
   - copia el archivo a un temporal y ejecuta los engines disponibles,
   - junta el resultado final,
   - guarda el registro en `local_fileanalyzer_scans`,
   - y si está activado: cuarentena automática y notificación.
5. Luego ves/gestionas todo desde:
   - páginas administrativas consultan tablas y muestran reportes;
   - servicios AJAX (`db/services.php`) exponen estadísticas/listados y acciones de cuarentena/liberación.

### 3.2. Taxonomía: estado y nivel de amenaza

El plugin resume el resultado con **dos cosas**:

- **Estado** (`status`) = “cómo quedó”:
  - `pending` (reservado para futuros flujos; en este código el registro se guarda ya “resuelto”)
  - `clean`
  - `suspicious`
  - `malware`
  - `error`
- **Nivel** (`threatlevel`) = “qué tan grave” (número `0..4`):
  - 0 = none, 1 = low, 2 = medium, 3 = high, 4 = critical

Regla rápida que usa `scanner`:
- Si algún engine devuelve `malware`, el resultado global se eleva a `malware`.
- Si no hay `malware` pero hay `suspicious`, el global queda en `suspicious`.
- `error` solo “gana” si todo lo demás venía `clean` (ej.: falló un engine, pero no hubo detecciones).

---

## 4. Instalación

Pasos típicos en Moodle:

1. Copia la carpeta del plugin a: `{moodle_root}/local/fileanalyzer/`
2. Entrar a Moodle como admin y **Administración del sitio → Notificaciones** (ahí Moodle detecta el plugin e instala la BD).
3. Luego configurar en **Administración del sitio → Plugins → Plugins locales → File Analyzer**.

Post-instalación: `local/fileanalyzer/db/install.php` inicializa valores por defecto vía `set_config(...)`.

---

## 5. Configuración

Todas las opciones se declaran en `local/fileanalyzer/settings.php` y se guardan como `get_config('local_fileanalyzer', '<clave>')`.

- **General**
  - `autoscan` (bool): escaneo al subir.
  - `autoquarantine` (bool): cuarentena automática si el nivel global ≥ 3.
  - `maxfilesize` (int MB): 0 sin límite; si se excede se registra como `error`.
  - `scan_extensions` (texto): lista CSV de extensiones a escanear. Vacío = todo.
- **Engines**
  - `heuristic_enabled` (bool)
  - `entropy_enabled` (bool)
- **ClamAV**
  - `clamav_enabled` (bool)
  - `clamav_path` (texto): ruta al binario (debe ser ejecutable).
- **VirusTotal**
  - `virustotal_enabled` (bool)
  - `virustotal_apikey` (secreto)
- **Notificaciones**
  - `notification_enabled` (bool)
  - `notification_recipients` (CSV emails)
- **Cuarentena**
  - `quarantine_days` (int): retención; 0 desactiva limpieza.

Sugerencias::
- **Activar** `autoscan`.
- Si se tiene ClamAV instalado en el servidor, **activa** `clamav_enabled` y revisar que `clamav_path` sea correcto.
- Dejar `autoquarantine` apagado al inicio si se esta probando, y activar cuando se confirme que no genera falsos positivos.



![Pantalla de configuración del plugin (settings.php)](./capturas/07-settings.png)

*Figura 1 — Configuración del plugin en Moodle: opciones generales, engines e integraciones (ClamAV/VirusTotal).*

---

## 6. Modelo de datos 

Definición en `local/fileanalyzer/db/install.xml`:

### 6.1. `local_fileanalyzer_scans`

Guarda **un registro por cada escaneo** (un “resultado final” por archivo analizado).

- Campos clave:
  - `contenthash` (SHA1 de Moodle `files.contenthash`)
  - `filename`, `filepath`, `filesize`, `mimetype`
  - `userid`, `courseid`
  - `status`, `threatlevel`
  - `threats_found` (JSON)
  - `scan_engines` (JSON de resultados engine por engine)
  - `quarantined` (0/1)
  - `scan_duration` (segundos)
  - `timecreated`, `timescanned`

### 6.2. `local_fileanalyzer_quarantine`

Registro de **elementos en cuarentena** (para saber qué pasó, cuándo y quién lo hizo).

- `scanid` (FK a scans)
- datos del `stored_file` original (component, filearea, itemid, contextid)
- `quarantined_by`
- `released` + `released_by` + `timereleased`

> Importante: esta tabla **no guarda el archivo “encerrado”** como tal. Guarda el **registro** (la evidencia) y, si hay `stored_file`, el plugin intenta borrar el archivo original al cuarentenar.

### 6.3. `local_fileanalyzer_signatures`

Base de datos de **firmas personalizadas**:

- `name`
- `pattern`
- `pattern_type` (`hex` o `regex`)
- `category`, `severity`
- `enabled`
- timestamps

---

## 7. Capacidades (roles/permisos)

Declaradas en `local/fileanalyzer/db/access.php`:

- `local/fileanalyzer:viewreports`: ver dashboard/reportes.
- `local/fileanalyzer:managequarantine`: gestionar cuarentena.
- `local/fileanalyzer:configure`: configurar el plugin.
- `local/fileanalyzer:managesignatures`: administrar firmas custom.
- `local/fileanalyzer:manualscan`: disparar escaneo manual.

Uso en el código:
- UI principal requiere `viewreports`.
- `quarantine.php` y acciones de cuarentena/liberación requieren `managequarantine`.
- `signatures.php` requiere `managesignatures`.

---

## 8. Eventos y observadores

### 8.1. Registro de observadores (`local/fileanalyzer/db/events.php`)

Se usan dos eventos del core (con prioridad alta `9999`) para escanear justo después de la subida:

- `\core\event\draft_file_added` → `observer::file_uploaded`
- `\core\event\assessable_uploaded` → `observer::assessable_uploaded`

### 8.2. Implementación (`local/fileanalyzer/classes/observer.php`)

#### `observer::file_uploaded(\core\event\draft_file_added $event)`

Qué hace, paso a paso:
- revisa si `autoscan` está activo,
- saca `userid` y `itemid` (desde `$event->other`),
- busca los archivos en `user/draft/<itemid>` con `get_file_storage()->get_area_files(...)`,
- por cada `stored_file` real (no “directorio”): crea `scanner` y llama `scan_file($file, $userid)`,
- si algo falla, captura la excepción y usa `debugging(...)` en `DEBUG_DEVELOPER`.

#### `observer::assessable_uploaded(\core\event\assessable_uploaded $event)`

Qué hace, paso a paso:
- revisa `autoscan`,
- lee `pathnamehashes` y por cada hash obtiene el archivo con `get_file_storage()->get_file_by_hash($hash)`,
- reutiliza una sola instancia de `scanner` (para no crear mil objetos),
- intenta deducir `courseid` a partir del `contextid` del evento.

---

## 9. Orquestador de escaneo: `scanner`

Archivo: `local/fileanalyzer/classes/scanner.php`  
Rol: coordinar engines, juntar el resultado final, guardarlo en BD, y ejecutar acciones después (cua­rentenar / notificar).

### 9.1. Selección de engines

En `__construct()` se registran todos:

- `signature_engine`
- `heuristic_engine`
- `entropy_engine`
- `clamav_engine`
- `virustotal_engine`

Luego `get_available_engines()` filtra por `is_available()` (dependiente de configuración y disponibilidad del sistema).

### 9.2. Escaneo al subir (`scan_file`)

Firma:
- `scan_file(\stored_file $file, ?int $userid = null, ?int $courseid = null): object`

Pasos principales:

1. **Lectura de metadatos** del `stored_file`: `contenthash`, `filename`, `mimetype`, `filesize`.
2. **Límite de tamaño**: `maxfilesize` (MB). Si se pasa:
   - inserta registro con `status = 'error'` y `scan_engines = []`.
3. **Caché por hash reciente** (para no repetir trabajo):
   - busca un scan del mismo `contenthash` con `timescanned > now - 3600`.
   - si existe, devuelve ese registro sin reescanear.
4. **Copia a temporal**:
   - `tempnam(sys_get_temp_dir(), 'mfa_')`
   - `copy_content_to($tmpfile)`
5. **Filtro por extensión**:
   - si la extensión no está en `scan_extensions`, se marca `clean` y se guarda como “skipped” en `scan_engines`.
6. **Ejecución de engines** (uno por uno):
   - itera por `get_available_engines()`
   - cada engine devuelve `scan_result` y se consolida:
     - `threats_found`: array acumulado,
     - `scan_engines`: resultados por engine (`to_array()`),
     - `threatlevel`: máximo,
     - `status`: peor estado.
   - si un engine lanza excepción: se inserta un resultado “error” para ese engine.
7. **Persistencia** en `local_fileanalyzer_scans`.
8. **Post-acciones**:
   - Auto-cuarentena si `threatlevel >= 3` y `autoquarantine` activo.
   - Email si `status == 'malware'` y `notification_enabled` activo.

### 9.3. Escaneo por ruta (`scan_file_path`)

Firma:
- `scan_file_path(string $filepath, string $filename, string $mimetype, int $userid = 0, ?int $courseid = null): object`

Uso típico: tareas ad-hoc o flujos manuales (no depende de `stored_file`).

Notas:
- usa `sha1_file($filepath)` como `contenthash` (aquí representa el hash del archivo del SO, no necesariamente el de `mdl_files`).
- no aplica filtro por extensiones ni cache de 1h (a diferencia de `scan_file`).

### 9.4. Cuarentena y notificaciones

#### `quarantine_file(object $scanrecord, ?\stored_file $file = null): void`

- Inserta un registro en `local_fileanalyzer_quarantine` con trazabilidad (si `stored_file` está disponible).
- Marca `local_fileanalyzer_scans.quarantined = 1`.
- Si recibe `stored_file`, intenta **borrar el archivo** (`$file->delete()`).
- Dispara el evento `\local_fileanalyzer\event\file_quarantined`.

#### `release_from_quarantine(int $quarantineid): void`

- Marca la entrada de cuarentena como liberada y actualiza `local_fileanalyzer_scans.quarantined = 0`.
- No “revive” el archivo si se borró. Es una liberación **administrativa** del estado/registro.

#### `send_threat_notification(object $scanrecord): void`

- Lee `notification_recipients` y envía email (uno a uno) con `email_to_user(...)`.
- Incluye en el cuerpo: scan id, hash, nivel, fecha y nombres de amenazas.

---

## 10. Engines de escaneo

### 10.1. `scan_engine_interface`

Archivo: `local/fileanalyzer/classes/engine/scan_engine_interface.php`

Contrato de un engine:

- `get_name(): string` identificador (ej. `signature`, `clamav`).
- `is_available(): bool` si se ejecuta (configuración + prerequisitos).
- `scan(string $filepath, string $filename, string $mimetype): scan_result` ejecuta análisis.

El tipo de retorno `scan_result` se define en `local/fileanalyzer/classes/scan_result.php` y se serializa con `to_array()` para almacenarse como JSON en BD.

### 10.2. `signature_engine` (firmas)

Archivo: `local/fileanalyzer/classes/engine/signature_engine.php`

Idea simple:
- motor “siempre disponible” (`is_available() => true`)
- combina firmas:
  - **built-in** (`BUILTIN_SIGNATURES`): patrones regex y “magic bytes” en hex,
  - **custom** desde BD (`local_fileanalyzer_signatures`).

Detalles importantes:
- lee el archivo completo en memoria: `file_get_contents($filepath)`.
- para rendimiento, limita regex a los primeros 1MB:
  - `$scancontent = substr($content, 0, 1048576)`
- para “magic bytes”, convierte a hex los primeros 4KB:
  - `$hexhead = bin2hex(substr($content, 0, 4096))`

Clasificación final:
- sin coincidencias → `clean`
- severidad máxima ≥ 3 → `malware`
- si hay coincidencias pero severidad < 3 → `suspicious`

Estructura de amenaza emitida:
- `name`, `category`, `severity`, `source` (`builtin` o `database`), y opcionalmente `signature_id`.

### 10.3. `heuristic_engine` (heurística)

Archivo: `local/fileanalyzer/classes/engine/heuristic_engine.php`

Idea:
- calcula un **puntaje (score)** sumando señales “raras”.
- umbrales:
  - `THRESHOLD_SUSPICIOUS = 30`
  - `THRESHOLD_MALWARE = 70`

Principales heurísticas:
- mismatch extensión vs MIME + validación de magic bytes (ej. `.jpg` pero inicia con `MZ` o `PK`).
- doble extensión “trampa” (ej. `document.pdf.exe`).
- indicadores de ofuscación:
  - alta densidad de base64,
  - concatenación excesiva,
  - líneas extremadamente largas.
- strings peligrosos:
  - acceso de red,
  - escritura arbitraria basada en input del usuario,
  - supresión de errores,
  - `preg_replace` con modificador `/e` (patrón legacy muy crítico).
- inspección de ZIP (si `ZipArchive` existe):
  - ejecutables dentro del zip,
  - path traversal en entries (`../`).
- null byte injection en nombre de archivo.

Resultado:
- score ≥ 70 → `malware` y nivel 4
- score ≥ 30 → `suspicious` y nivel \(\ge 2\)
- si no → `clean`

Incluye metadata:
- `heuristic_score`, `details`, `thresholds`.

### 10.4. `entropy_engine` (entropía)

Archivo: `local/fileanalyzer/classes/engine/entropy_engine.php`

Propósito:
- detectar contenido **muy aleatorio** (típico de payloads empaquetados/cifrados/ofuscados) usando entropía de Shannon, sobre todo en archivos tipo script.

Comportamiento:
- salta formatos donde la entropía alta es normal (zip/jpg/pdf/docx/exe/…).
- calcula:
  - entropía global,
  - entropía por chunks de 4KB y ratio de chunks “altos”.

Umbrales (para extensiones consideradas “script”):
- `SCRIPT_ENTROPY_SUSPICIOUS = 6.0` → `suspicious` nivel 2
- `SCRIPT_ENTROPY_PACKED = 7.2` → `malware` nivel 3

Además:
- si el ratio de chunks con alta entropía sugiere blob embebido, genera amenaza `Entropy.EmbeddedBlob`.

### 10.5. `clamav_engine` (ClamAV)

Archivo: `local/fileanalyzer/classes/engine/clamav_engine.php`

Disponibilidad:
- requiere `clamav_enabled` y que `clamav_path` exista y sea ejecutable (`is_executable`).

Ejecución:
- ejecuta el binario con `exec()`:
  - `clamscan --no-summary <file>`
- interpreta return codes:
  - 0: clean
  - 1: malware (extrae nombre de amenaza del output)
  - 2: error

Categoriza la amenaza ClamAV a la taxonomía del plugin (`trojan`, `worm`, `ransomware`, etc.) por heurística de texto.

### 10.6. `virustotal_engine` (VirusTotal hash lookup)

Archivo: `local/fileanalyzer/classes/engine/virustotal_engine.php`

Disponibilidad:
- `virustotal_enabled` y `virustotal_apikey` no vacío.

Privacidad:
- **NO** sube el archivo. Calcula `SHA-256` localmente y consulta:
  - `https://www.virustotal.com/api/v3/files/<sha256>`

Resultados:
- HTTP 404: hash no conocido → se considera `clean`.
- HTTP != 200: `error`.
- si hay detecciones:
  - `malicious >= 10` → `malware` nivel 4
  - `malicious >= 3` → `malware` nivel 3
  - `malicious >= 1` o `suspicious >= 2` → `suspicious` nivel 2

Metadata:
- `hash`, `vt_stats`, `detections` (hasta 10), `vt_link`.

---

## 11. Tareas programadas y ad-hoc

### 11.1. Registro de tareas (`local/fileanalyzer/db/tasks.php`)

- `\local_fileanalyzer\task\scheduled_scan`
  - cada día a las 03:00
- `\local_fileanalyzer\task\cleanup_quarantine`
  - domingo a las 04:30

### 11.2. `scheduled_scan` (nocturna)

Archivo: `local/fileanalyzer/classes/task/scheduled_scan.php`

- selecciona hasta 200 archivos recientes (últimas 24h) en `mdl_files` que **todavía no tengan** scan asociado por `contenthash`.
- intenta inferir `courseid` vía contexto.
- escanea usando `scanner::scan_file()`.
- emite trazas con `mtrace()`.

### 11.3. `cleanup_quarantine` (retención)

Archivo: `local/fileanalyzer/classes/task/cleanup_quarantine.php`

- lee `quarantine_days`.
- si es 0: desactiva limpieza.
- si no: elimina entradas de cuarentena `released=0` más antiguas que el umbral.

### 11.4. `adhoc_scan` (asíncrona)

Archivo: `local/fileanalyzer/classes/task/adhoc_scan.php`

- recibe `fileid` en `custom_data`.
- obtiene `stored_file` por id y lo escanea.
- útil para diferir escaneo en escenarios de rendimiento.

---

## 12. API externa (AJAX): `external`

Archivo: `local/fileanalyzer/classes/external.php`  
Registro: `local/fileanalyzer/db/services.php`

Funciones expuestas (AJAX):

- `local_fileanalyzer_get_dashboard_stats`
  - clase: `\local_fileanalyzer\external`
  - método: `get_dashboard_stats`
  - capacidad: `local/fileanalyzer:viewreports`
- `local_fileanalyzer_get_recent_scans`
  - `get_recent_scans(limit, offset, status)`
  - capacidad: `viewreports`
- `local_fileanalyzer_quarantine_file`
  - `quarantine_file(scanid)`
  - capacidad: `managequarantine`
- `local_fileanalyzer_release_file`
  - `release_file(quarantineid)`
  - capacidad: `managequarantine`

Patrón de seguridad aplicado:
- `validate_context(context_system::instance())`
- `require_capability(...)`
- validación de parámetros con `validate_parameters(...)`.

---

## 13. Interfaz de administración (UI)

Todas las páginas requieren `require_login()` y operan en `context_system`.

### 13.1. Dashboard (`index.php`)

Responsabilidades:
- calcula KPIs por consultas a `local_fileanalyzer_scans` y `local_fileanalyzer_quarantine`.
- muestra engines activos consultando `scanner->get_available_engines()`.
- lista amenazas recientes y escaneos recientes.



![Dashboard del plugin (KPIs y amenazas recientes)](./capturas/01-dashboard.png)

*Figura 2 — Dashboard: KPIs principales, engines activos y tabla de amenazas/escaneos recientes.*

### 13.2. Listado de escaneos (`scans.php`)

- soporta filtros:
  - `status` (clean/suspicious/malware/error)
  - `page`, `perpage`
- consulta con `count_records_select` + `get_records_select`.
- usa `paging_bar` para paginación.

![Listado de escaneos con filtros y acceso al detalle](./capturas/02-scans.png)

*Figura 3 — Listado de escaneos: filtros por estado (clean/suspicious/malware/error), tabla y enlace a detalle por cada registro.*

### 13.3. Detalle (`detail.php`)

- carga el registro `local_fileanalyzer_scans` por `id`.
- decodifica JSON:
  - `threats_found`
  - `scan_engines`
- muestra:
  - metadatos del archivo,
  - resumen (estado, nivel, duración, cuarentena),
  - amenazas,
  - resultados engine por engine (metadata y amenazas específicas).

Acciones (con `sesskey`):
- `action=quarantine` (si tiene `managequarantine`)
- `action=release` (si tiene `managequarantine` y hay entrada activa)

![Detalle de escaneo (ejemplo limpio)](./capturas/03-detail-clean.png)

*Figura 4 — Detalle (clean): metadatos del archivo, resumen del resultado y desglose por engines.*

![Detalle de escaneo (ejemplo con detección)](./capturas/04-detail-malware.png)

*Figura 5 — Detalle (malware): estado/nivel, listado de amenazas encontradas y resultados engine por engine.*

### 13.4. Cuarentena (`quarantine.php`)

- requiere `local/fileanalyzer:managequarantine`.
- consulta join `local_fileanalyzer_quarantine` + `local_fileanalyzer_scans`.
- acciones:
  - `release` → `scanner->release_from_quarantine($qid)`
  - `delete` → elimina registro de cuarentena (no toca el scan)

![Listado de cuarentena con acciones](./capturas/05-quarantine.png)

*Figura 6 — Cuarentena: lista de elementos aislados y acciones disponibles (Release/Delete).*

### 13.5. Firmas custom (`signatures.php`)

- requiere `local/fileanalyzer:managesignatures`.
- permite:
  - **add**: inserta firma; valida regex con `preg_match` para evitar patrones inválidos.
  - **toggle**: habilitar/deshabilitar
  - **delete**

![Gestión de firmas personalizadas](./capturas/06-signatures.png)

*Figura 7 — Firmas personalizadas: formulario de alta y tabla de firmas (habilitar/deshabilitar, borrar).*

---

## 14. Privacidad (GDPR)

Archivo: `classes/privacy/provider.php`

Implementa:
- `\core_privacy\local\metadata\provider`
- `\core_privacy\local\request\core_userlist_provider`
- `\core_privacy\local\request\plugin\provider`

Declaración de metadata:
- registra que almacena datos en `local_fileanalyzer_scans` (hash, filename, userid, status, timecreated).

Exportación:
- exporta registros por usuario en contexto de sistema.

Borrado:
- permite borrar por usuario o por lista de usuarios.
- `delete_data_for_all_users_in_context` borra scans y quarantine en contexto sistema.

---

## 15. Localización (idiomas)

Archivos:
- `lang/en/local_fileanalyzer.php`
- `lang/es/local_fileanalyzer.php`

Contienen:
- nombres de páginas/acciones,
- textos de settings,
- nombres de engines y categorías,
- mensajes y confirmaciones.

---

## 16. Puntos de extensión y mantenimiento

### 16.1. Añadir un engine nuevo

1. Crear clase en `classes/engine/` que implemente `scan_engine_interface`.
2. Implementar:
   - `get_name()` (id único)
   - `is_available()` (config/prerequisitos)
   - `scan()` (devuelve `scan_result`)
3. Registrar el engine en `scanner::__construct()` con `register_engine(new <engine>())`.
4. (Opcional) exponer setting(s) en `settings.php` y strings en `lang/*`.

### 16.2. Interpretación de resultados

Los consumidores (UI/API) deberían leer:
- `local_fileanalyzer_scans.threats_found` (JSON array)
- `local_fileanalyzer_scans.scan_engines` (JSON array con estructura `scan_result::to_array()` o error sintetizado)

Estructura típica de amenaza:

- `name`: identificador humano (ej. `PHP.WebShell.C99`)
- `category`: `webshell|backdoor|trojan|worm|ransomware|miner|phishing|exploit|dropper|generic`
- `severity`: `1..4`
- `source`: `builtin|database|heuristic|entropy|clamav|virustotal`
- `detail` (opcional): texto explicativo.

### 16.3. Consideraciones operativas

- **Rendimiento**:
  - engines leen contenido en memoria; en archivos grandes puede ser costoso.
  - `signature_engine` limita regex a 1MB para evitar degradación.
  - `scanner` cachea por hash durante 1h.
- **Cuarentena**:
  - si se pasa un `stored_file` a `quarantine_file`, se intenta borrar físicamente.
  - la UI de “release” solo cambia estado; no restaura el binario.
- **Seguridad**:
  - acciones sensibles con `sesskey` + `require_capability`.
  - VirusTotal: se recomienda revisar políticas de privacidad y cumplimiento (aunque solo se envía hash).

---

## Apéndice A. Mini glosario 

- **engine**: “módulo” que analiza un archivo (ej. ClamAV, heurística, firmas).
- **`stored_file`**: el objeto de Moodle que representa un archivo guardado en el sistema de archivos interno.
- **`contenthash`**: hash que Moodle usa para identificar el contenido del archivo (en `mdl_files`).
- **caché por hash**: si el mismo archivo (mismo hash) se analizó hace poco, se reutiliza el resultado.
- **cua­rentenar**: marcar/registrar un archivo como peligroso y (si se puede) borrar el original para que no se use.

