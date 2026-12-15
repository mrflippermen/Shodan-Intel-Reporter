# Shodan Intelligence Research

## Alcance y gobernanza / Scope and governance

Repositorio de investigación de seguridad. Uso limitado a entornos propios o expresamente autorizados. No utilizar contra terceros sin permiso.

Minimizar y anonimizar datos de exposición; no publicar información identificable de organizaciones sin permiso.

- No incluir secretos, información de clientes ni datos personales.
- Conservar atribución, licencias y procedencia de los materiales.
- Reportar problemas de seguridad de forma privada al mantenedor; no adjuntar datos sensibles en issues públicos.
- No se ha certificado ni validado la seguridad operativa de este proyecto en esta revisión.

## Documentación original / Original documentation

```
   ███████╗██╗  ██╗ ██████╗ ██████╗  █████╗ ███╗   ██╗    ██╗███╗   ██╗████████╗███████╗██╗     
   ██╔════╝██║  ██║██╔═══██╗██╔══██╗██╔══██╗████╗  ██║    ██║████╗  ██║╚══██╔══╝██╔════╝██║     
   ███████╗███████║██║   ██║██║  ██║███████║██╔██╗ ██║    ██║██╔██╗ ██║   ██║   █████╗  ██║     
   ╚════██║██╔══██║██║   ██║██║  ██║██╔══██║██║╚██╗██║    ██║██║╚██╗██║   ██║   ██╔══╝  ██║     
   ███████║██║  ██║╚██████╔╝██████╔╝██║  ██║██║ ╚████║    ██║██║ ╚████║   ██║   ███████╗███████╗
   ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝    ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝
                                                                                                   
                    ██████╗ ███████╗██████╗  ██████╗ ██████╗ ████████╗███████╗██████╗           
                    ██╔══██╗██╔════╝██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝██╔══██╗          
                    ██████╔╝█████╗  ██████╔╝██║   ██║██████╔╝   ██║   █████╗  ██████╔╝          
                    ██╔══██╗██╔══╝  ██╔═══╝ ██║   ██║██╔══██╗   ██║   ██╔══╝  ██╔══██╗          
                    ██║  ██║███████╗██║     ╚██████╔╝██║  ██║   ██║   ███████╗██║  ██║          
                    ╚═╝  ╚═╝╚══════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝          
```

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Shodan](https://img.shields.io/badge/Shodan-Compatible-red.svg)](https://www.shodan.io/)

> **Professional intelligence reporting tool for Shodan scan data with CVE analysis and multi-format export.**

---

## 🇬🇧 English

### Description

**Shodan Intel Reporter** transforms raw Shodan JSON exports into actionable intelligence reports. Perfect for external attack surface assessments, vulnerability management, and OSINT operations.

**Key Features:**
- 📊 **Professional PDF Reports** with statistical analysis
- 🔍 **CVE Severity Scoring** and prioritization
- 🌍 **Geographic Distribution** analysis
- 📈 **Port/Service Clustering** identification
- 💾 **Multi-Format Export** (PDF, JSON, Markdown)
- 🎨 **Custom Banner Support** for branded reports
- 📉 **Dataclass Architecture** for type safety

### Why This Tool?

Shodan provides the data, **Shodan Intel Reporter provides the analysis**. Ideal for:
- Client-facing penetration test reports
- Automated vulnerability scanning workflows
- Asset inventory and exposure tracking
- Red Team reconnaissance documentation

### Features

✅ **Automated Analysis**: Parse thousands of Shodan results automatically  
✅ **CVE Identification**: Detect and prioritize vulnerabilities  
✅ **Visual Reports**: Professional PDF generation with tables and stats  
✅ **Geographic Insights**: Country/city distribution of assets  
✅ **Service Detection**: Automatic port/service clustering  
✅ **Zero Hardcoding**: All configuration via CLI arguments  

### Installation

```bash
git clone https://github.com/mrflippermen/Shodan-Intel-Reporter.git
cd Shodan-Intel-Reporter
pip install -r requirements.txt
```

### Usage

#### Basic PDF Report

```bash
python src/generaReporteShodan.py -i scan_results.json -o report.pdf
```

#### Custom Branded Report

```bash
python src/generaReporteShodan.py \
    -i results.json \
    -o client_report.pdf \
    -b company_banner.png
```

#### Export for Analysis

```bash
# JSON export for scripting
python src/generaReporteShodan.py -i results.json -f json -o analysis.json

# Markdown for documentation
python src/generaReporteShodan.py -i results.json -f markdown -o report.md
```

### Command Reference

```
required arguments:
  -i, --input FILE     Shodan JSON export file

optional arguments:
  -o, --output FILE    Output file path
  -f, --format FORMAT  Output format: pdf, json, markdown (default: pdf)
  -b, --banner IMAGE   Custom banner image (PNG/JPG) for PDF
  -v, --verbose        Verbose logging
```

### Sample Output

#### PDF Report Includes:
- Executive summary with asset count
- Vulnerability statistics (Critical/High/Medium/Low)
- Geographic distribution map
- Port/service breakdown
- Detailed asset table with:
  - IP addresses
  - Hostnames
  - Open ports
  - Detected services
  - CVE identifiers
  - Organization/ISP info

#### JSON Export Includes:
```json
{
  "statistics": {
    "total_assets": 1234,
    "total_vulns": 42,
    "unique_ports": [80, 443, 22, 3389],
    "countries": {"US": 500, "UK": 234},
    "cve_severity": {
      "Critical": 5,
      "High": 12,
      "Medium": 20,
      "Low": 5
    }
  },
  "assets": [...]
}
```

### Project Structure

```
Shodan-Intel-Reporter/
├── src/
│   ├── generaReporteShodan.py
│   └── __init__.py
├── examples/
│   ├── sample_report.pdf
│   └── sample_banner.png
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

---

## 🇪🇸 Español

### Descripción

**Shodan Intel Reporter** transforma exportaciones JSON de Shodan en reportes de inteligencia accionables. Perfecto para evaluaciones de superficie de ataque externa, gestión de vulnerabilidades y operaciones OSINT.

**Características Clave:**
- 📊 **Reportes PDF Profesionales** con análisis estadístico
- 🔍 **Scoring de Severidad CVE** y priorización
- 🌍 **Análisis de Distribución Geográfica**
- 📈 **Clustering de Puertos/Servicios**
- 💾 **Exportación Multi-Formato** (PDF, JSON, Markdown)
-  **Soporte de Banner Personalizado** para reportes con marca

### Instalación

```bash
git clone https://github.com/mrflippermen/Shodan-Intel-Reporter.git
cd Shodan-Intel-Reporter
pip install -r requirements.txt
```

### Uso Básico

```bash
# Reporte PDF básico
python src/generaReporteShodan.py -i resultados.json -o reporte.pdf

# Con banner personalizado
python src/generaReporteShodan.py -i resultados.json -o reporte.pdf -b logo.png

# Exportar JSON para análisis
python src/generaReporteShodan.py -i resultados.json -f json -o analisis.json
```

### Ejemplo de Salida

El reporte incluye:
- Resumen ejecutivo con conteo de activos
- Estadísticas de vulnerabilidades
- Distribución geográfica
- Desglose de puertos/servicios
- Tabla detallada de activos

---

## 📋 Requirements

- Python 3.8+
- reportlab>=4.0.0
- Pillow>=10.0.0

## 🔒 Legal Disclaimer

**FOR AUTHORIZED SECURITY TESTING ONLY**

This tool is for authorized external attack surface assessments only. Only scan systems you own or have written permission to assess.

## 📜 License

MIT License - see [LICENSE](LICENSE) file for details.

## 👤 Author

**Esteban Jiménez**
- 🏆 Top 1 Hack The Box Ecuador
- 🎯 Red Team Operator
- 🔗 [GitHub](https://github.com/virtualshoot)

## 🙏 Acknowledgments

- Shodan.io for providing comprehensive internet scanning
- ReportLab team for PDF generation library

---

**⚠️ Use responsibly. Happy hunting!**

## Research stewardship / Gestión de la investigación

Evaluar sensibilidad de informes antes de compartirlos; eliminar identificadores de organizaciones y detalles de infraestructura de ejemplos públicos.

| Review area | Required evidence |
| --- | --- |
| Authorization | Written scope and permitted disclosure, retained privately |
| Provenance | Source, license and redistribution rights |
| Privacy | Review of sensitive data and restricted artifacts |
| Publication | Maintainer approval and disclosure review |

Status: governance review only. This section does not document new operational functionality or imply successful security testing. Do not include sensitive evidence in public issues.
