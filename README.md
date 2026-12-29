![Rorschach NIDS Banner](./banner-rorschach.png)

# Rorschach NIDS

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![UI: Slint](https://img.shields.io/badge/UI-Slint-2ea44f.svg)](https://slint.dev/)
[![Release](https://img.shields.io/github/v/release/miguedrive/rorschach?label=Release)](https://github.com/miguedrive/rorschach/releases/latest)

**Rorschach NIDS** es un sistema de detección de intrusos en red (NIDS) y monitor de red local (LAN) de código abierto (**GPLv3**) escrito en **Rust** con interfaz gráfica en **Slint**. Está diseñado para ofrecer arranque instantáneo, monitoreo en tiempo real de conexiones salientes, detección de minería oculta (*cryptomining*), identificación de bots/C2 y descubrimiento progresivo de dispositivos en la red local.

---

## Descarga

* **Windows (Instalador MSI - x86_64):**
  [Descargar última versión (`rorschach-gui-0.1.1-x86_64.msi`)](https://github.com/miguedrive/rorschach/releases/latest)
* **Linux (Binario - x86_64):**
  [Descargar última versión (`rorschach-gui-linux-x86_64.tar.gz`)](https://github.com/miguedrive/rorschach/releases/latest)
* **Todas las versiones y código fuente:**
  [GitHub Releases](https://github.com/miguedrive/rorschach/releases)

> **Nota sobre privilegios:** Para aplicar o quitar reglas de bloqueo en el firewall del sistema operativo, ejecutá **Rorschach NIDS** como **Administrador** en Windows o con `root`/`sudo` en Linux.

---

## ¿Por qué Rorschach NIDS?

* **Ligero y rápido (Rust + Slint):** Sin navegadores embebidos ni runtimes pesados. La interfaz abre de inmediato y procesa el análisis en segundo plano sin congelarse.
* **Escaneo progresivo en vivo:** El inventario LAN muestra al instante los equipos vistos recientemente y va agregando/actualizando cada host a medida que responde en la subred.
* **Privacidad y operación local:** La allowlist, el historial de alertas, el caché LAN y los feeds descargados se guardan localmente en tu equipo.
* **Acción directa desde la UI:** Permití o bloqueá IPs remotas y equipos de la LAN con un clic, con protección integrada para evitar bloquear por error tu propia IP o el router (gateway).

---

## Características principales

### 1. Monitor NIDS en tiempo real (`Detections & NIDS`)
* **Análisis de conexiones salientes:** Inspecciona conexiones TCP activas (`netstat` en Windows / `ss` en Linux) con resolución PTR inversa en paralelo y timeouts cortos.
* **Detección contra feeds de amenazas:** Contrasta IPs y dominios resueltos contra feeds públicos descargados en caché local (+25.000 indicadores).
* **Detección de minería oculta (Red y Procesos):**
  * Identifica puertos Stratum/pools (`3002`, `3004`, `3015`, `3333`, `4444`, `5555`, `7777`, `8333`, `14444`, `17070`, `45560`, `50001`, `50002`) y palabras clave de pools.
  * Escanea procesos locales (`tasklist` / `ps`) en busca de binarios conocidos (`xmrig`, `minerd`, `lolminer`, `t-rex`, `nbminer`, `gminer`, etc.).
* **Detección de VPN / túneles ocultos:** Mantiene una línea base de adaptadores virtuales (`TUN`/`TAP`/`WireGuard`/`VPN`) y rutas por defecto (`0.0.0.0/0`), alertando ante cambios inesperados.
* **Análisis de comportamiento:** Detecta puertos sospechosos (Telnet `23`, IRC `6660-6669`) y conexiones con múltiples puertos simultáneos hacia la misma IP externa.
* **Filtros rápidos y notificaciones:** Filtrado por `All`, `ESTABLISHED`, `TIME_WAIT` y `Alerts`, historial persistente y notificaciones nativas del sistema.

### 2. Inventario de Red Local (`LAN Inventory`)
* **Escaneo por streaming:** Muestra resultados en vivo mientras recorre la subred `/24`.
* **Caché de las últimas 6 horas:**
  * **Verde:** dispositivo online en el escaneo actual.
  * **Rojo (`<= 6h`):** dispositivo visto en las últimas 6 horas que no respondió en la pasada actual.
* **Identificación de equipos:** Tipo de enlace (`Wi-Fi` / `Ethernet`), fabricante por MAC (OUI), hostname y alerta de equipos nuevos en la red.

### 3. Feeds de Amenazas (`Threat Feeds`)
* Sincronización bajo demanda con barra de progreso y velocidad de descarga en tiempo real (`KB/s` / `MB/s`).
* Almacenamiento en caché local para evaluar conexiones en milisegundos.

---

## Mini Documentación

### Uso de la Lista Blanca (`allowlist`)
Para evitar falsos positivos con IPs o servicios de confianza, editá el archivo `rorschach_allowlist.txt` ubicado en el directorio temporal del sistema (`%TEMP%` en Windows o `/tmp` en Linux). Soporta una entrada por línea:

```text
# IP exacta
192.168.1.50

# Subred CIDR IPv4
10.0.0.0/24

# Fragmento de dominio o hostname
mi-servicio.local
vpn.empresa.com
```

### Archivos de datos locales
| Archivo | Propósito |
| :--- | :--- |
| `rorschach_lan_history.json` | Caché de equipos LAN vistos en las últimas 6 horas. |
| `rorschach_known_macs.json` | Registro de direcciones MAC conocidas para alertar equipos nuevos. |
| `rorschach_nids_history.json` | Historial persistente de alertas NIDS (hasta 150 entradas). |
| `rorschach_vpn_baseline.json` | Línea base de interfaces VPN y rutas por defecto (`0.0.0.0/0`). |
| `rorschach_threat_feed.txt` | Caché local de indicadores de amenazas descargados. |
| `rorschach_allowlist.txt` | Lista blanca local de IPs, subredes CIDR y dominios. |

### Estructura del proyecto
* `crates/rorschach-core/src/lib.rs`: Escaneo LAN (estándar y streaming), listado de conexiones TCP y sincronización de dispositivos conocidos.
* `crates/rorschach-core/src/nids.rs`: Motor NIDS (feeds, botnets, minería, VPN/túneles, allowlist CIDR e historial).
* `crates/rorschach-core/src/miner_shield.rs`: Firmas de red y procesos de criptominería.
* `crates/rorschach-core/src/updater.rs`: Descarga y caché local de feeds de amenazas.
* `crates/rorschach-gui/src/main.rs`: Integración con Slint, hilos en segundo plano, caché LAN de 6 horas y notificaciones.
* `crates/rorschach-gui/ui/main.slint`: Definición visual de la interfaz.

---

## Compilación desde el código fuente

### Ejecutar en modo desarrollo
```powershell
cargo run -p rorschach-gui
```

### Compilar todo el workspace en modo release
```powershell
cargo build --release --workspace
```
El ejecutable queda en `target/release/rorschach-gui.exe`.

### Generar el instalador `.msi` en Windows (WiX v3.14 + `cargo-wix`)
```powershell
$wixBin = "C:\Program Files (x86)\WiX Toolset v3.14\bin"
cargo wix -p rorschach-gui --no-build -b $wixBin --nocapture
```
El instalador se genera en `target\wix\rorschach-gui-0.1.0-x86_64.msi`.

---

## Licencia

Distribuido bajo la licencia **GNU General Public License v3.0 (GPLv3)**.
