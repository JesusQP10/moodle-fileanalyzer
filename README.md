# 🛡️ File Analyzer | Malware Scanner para Moodle

![Moodle](https://img.shields.io/badge/Moodle-5.0+-orange.svg)
![PHP](https://img.shields.io/badge/PHP-8.1+-blue.svg)
![License](https://img.shields.io/badge/License-GPL_v3-green.svg)
![Status](https://img.shields.io/badge/Status-Active-success.svg)

**Idioma / Language:** **Español** · [English](README_EN.md)

**File Analyzer** (`local_fileanalyzer`) es un plugin local de seguridad para Moodle diseñado para interceptar, analizar y bloquear archivos maliciosos en el momento de la subida.

Implementa un orquestador que evalúa los ficheros a través de múltiples motores de análisis: **firmas personalizadas, heurística avanzada, cálculo de entropía, integración con ClamAV y reputación de hashes vía VirusTotal API.**

📖 **Documentación completa:** [Español (ES)](DOCUMENTACION.md) | [English (EN)](DOCUMENTACION_EN.md)

---

## ⚡ Características Principales

### 🔍 Análisis y Detección

- **Escaneo Automático:** Intercepta eventos del core de Moodle (`draft_file_added`, `assessable_uploaded`) para escanear archivos en tiempo real.
- **Arquitectura Multi-Motor:** Combina análisis estático, heurístico y consulta de inteligencia de amenazas (CTI).
- **Cuarentena Activa:** Capacidad para aislar y borrar el `stored_file` malicioso (si aplica), con opciones de liberación (**release**) o eliminación (**delete**).

### 📊 Administración y Telemetría

- **Panel de Seguridad (Dashboard):** KPIs, estado de motores y monitorización de amenazas recientes.
- **Auditoría Detallada:** Historial de escaneos paginado, filtros por estado y desglose por motor.
- **Gestor de Firmas:** BBDD propia para desplegar firmas personalizadas (Regex/Hex) contra amenazas específicas del entorno.

### 🛡️ Operaciones y Cumplimiento

- **Alertas Tempranas:** Notificaciones por correo ante detección de malware crítico (opcional).
- **Privacidad por Diseño (GDPR):** Implementación de `local/fileanalyzer/classes/privacy/provider.php`.

---

## ⚙️ Motores de Análisis (Engines)

El orquestador distribuye la carga entre los siguientes motores (configurables desde la interfaz de administración):

| Motor | Metodología de Detección | Disponibilidad |
|:---|:---|:---|
| **Signature** | Coincidencia de patrones (Hex/Regex) mediante firmas *built-in* y BBDD. | Siempre Activo |
| **Heuristic** | Sistema de puntuación (*score*) basado en anomalías: *mismatch* MIME/extensión, doble extensión, ofuscación, inspección de ZIPs. | Configurable |
| **Entropy** | Entropía de Shannon para detectar *payloads* empaquetados o cifrados en scripts. | Configurable |
| **ClamAV** | Integración a nivel de sistema con `clamscan/clamdscan`. | Requiere binario en servidor |
| **VirusTotal** | Consulta de reputación mediante hash **SHA-256** (privacidad: no sube el fichero). | Requiere API Key |

---

## 🚀 Instalación y Despliegue

1. Copia la carpeta del plugin desde este repo a tu Moodle:

```bash
cp -r local/fileanalyzer /ruta/a/moodle/local/
```

2. Accede a Moodle con privilegios de administrador y navega a **Administración del sitio → Notificaciones** para ejecutar la instalación.
3. Configura parámetros y claves API en **Administración del sitio → Plugins → Plugins locales → File Analyzer**.
4. Accede al dashboard:
   - `https://TU_MOODLE/local/fileanalyzer/index.php`

---

## 🧪 Entorno de Pruebas (Test Samples)

El directorio `local/fileanalyzer/test-samples/` incluye archivos benignos diseñados para detonar alertas específicas (phishing HTML simulado, cadenas de ofuscación típicas) sin suponer un riesgo real.

Súbelos a Moodle con `autoscan` activado para validar la ingesta de datos y el comportamiento de la UI (Dashboard, listado, detalle y Cuarentena).

---

## 📸 Capturas

Las capturas usadas en la documentación están en `capturas/`.

![Dashboard](./capturas/01-dashboard.png)

![Listado de escaneos](./capturas/02-scans.png)

---

## 📂 Arquitectura del Directorio

```text
fileanalyzer/
├── capturas/                       # Assets gráficos para documentación
├── local/
│   └── fileanalyzer/               # Plugin listo para copiar a Moodle
│       ├── classes/                # Lógica core: engines/orquestador/observers/GDPR
│       ├── db/                     # Esquema XML, capabilities, eventos y servicios
│       ├── lang/                   # Internacionalización (ES/EN)
│       ├── test-samples/           # Muestras inofensivas para validación de motores
│       └── *.php                   # Interfaces de usuario (UI) y metadatos
├── DOCUMENTACION.md                # Documentación completa (ES)
├── DOCUMENTACION_EN.md             # Full documentation (EN)
└── README.md
```

---

## 💻 Requisitos del Sistema

- **Moodle:** 5.0+ / 5.1.x (requiere build `2024100700` o superior)
- **PHP:** 8.1+
- **Base de datos:** PostgreSQL, MySQL o MariaDB

---

## Aviso de Responsabilidad

Este proyecto tiene fines educativos e investigativos. Aunque implementa técnicas de detección reales, no sustituye a una solución Endpoint Detection and Response (EDR), un antivirus a nivel de sistema o un equipo especializado de respuesta ante incidentes (DFIR).
