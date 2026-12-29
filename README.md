Rorschach NIDS

Rorschach NIDS es un monitor de red local (LAN) y sistema de detección de intrusiones (NIDS) de escritorio escrito en Rust con interfaz gráfica en Slint. Permite auditar dispositivos conectados en la subred, inspeccionar conexiones externas activas, detectar indicios de botnets/C2, minería de criptomonedas y túneles VPN no autorizados, además de aplicar reglas de bloqueo en el firewall del sistema operativo.
---
Características Principales
1. Monitor NIDS en Tiempo Real (`Detections & NIDS`)
Análisis de conexiones externas: Lista las conexiones TCP salientes activas (vía `netstat` en Windows / `ss` en Linux), resolviendo registros PTR inversos en paralelo con timeout rápido.
Detección contra Feeds de Inteligencia: Contrasta IPs y dominios resueltos contra feeds públicos de amenazas descargados localmente (más de 25,000 indicadores).
Detección de Minería (Red y Procesos):
Identifica puertos Stratum/pools comunes (`3002`, `3004`, `3015`, `3333`, `4444`, `5555`, `7777`, `8333`, `14444`, `17070`, `45560`, `50001`, `50002`) y palabras clave de pools en el host resuelto.
Escanea procesos locales activos (`tasklist` / `ps`) en busca de binarios de mineros conocidos (`xmrig`, `minerd`, `lolminer`, `t-rex`, `nbminer`, `gminer`, etc.).
Detección de VPN / Túneles Ocultos: Mantiene una línea base local de adaptadores virtuales (`TUN`/`TAP`/`WireGuard`/`VPN`) y rutas por defecto (`0.0.0.0/0`), alertando ante cambios inesperados.
Análisis de Comportamiento: Alerta sobre puertos heredados/sospechosos (Telnet `23`, IRC `6660-6669`) y conexiones con múltiples puertos simultáneos hacia la misma IP externa.
Allowlist Local: Permite excluir IPs exactas, subredes CIDR IPv4 (ej. `10.0.0.0/24`) o fragmentos de dominio desde el archivo `rorschach_allowlist.txt` en el directorio temporal del sistema.
Historial y Notificaciones: Registra un historial persistente de alertas (`rorschach_nids_history.json`) y envía notificaciones nativas del sistema operativo ante amenazas críticas.
2. Inventario de Red Local (`LAN Inventory`)
Escaneo progresivo por streaming: Abre la interfaz de inmediato y descubre equipos en la subred `/24` en pasadas sucesivas, agregando y actualizando cada dispositivo en tiempo real sin congelar la UI.
Caché de las últimas 6 horas: Persiste los equipos vistos recientemente en `rorschach_lan_history.json`.
Indicador verde: dispositivo online en el escaneo actual.
Indicador rojo (`visto <= 6h`): dispositivo detectado dentro de las últimas 6 horas que no respondió en la pasada actual.
Identificación de equipos: Detección de tipo de enlace (`Wi-Fi` / `Ethernet`), fabricante por prefijo MAC (OUI), hostname y detección de equipos nuevos en la LAN (`rorschach_known_macs.json`).
Protección contra autobloqueo: Impide bloquear la IP local y la IP del router principal (gateway).
3. Feeds de Amenazas (`Threat Feeds`)
Sincronización bajo demanda con barra de progreso y velocidad de descarga en tiempo real (`KB/s` / `MB/s`).
Almacenamiento local de indicadores en caché para operación rápida y sin depender de consultas externas por cada conexión.
---
Cambios y Optimizaciones Recientes
Arranque instantáneo y UI no bloqueante:
Se movieron el escaneo LAN y el ciclo NIDS a hilos en segundo plano con `slint::invoke_from_event_loop`.
Se añadió `scan_local_network_streaming` en `rorschach-core` para emitir dispositivos progresivamente en lugar de esperar a que termine toda la subred.
Se precarga el caché reciente de LAN al iniciar para que la lista no aparezca vacía.
Reducción de consultas al firewall por fila:
En `main.rs`, el estado de bloqueo (`is_ip_blocked`) se calcula una sola vez por ciclo en un `HashSet` y se reutiliza al filtrar o renderizar listas, evitando llamadas repetitivas al sistema operativo.
Estabilidad y separación modular:
Se limpiaron y separaron los módulos del core (`lib.rs`, `nids.rs`, `miner_shield.rs`) para eliminar errores de compilación.
Claridad en el estado de LAN:
Leyenda y detalles actualizados para explicar claramente el indicador verde (online) y rojo (visto en las últimas 6 horas).
---
Estructura del Proyecto
`crates/rorschach-core/src/lib.rs`: Escaneo de red local (estándar y progresivo/streaming), listado de conexiones activas TCP y sincronización de dispositivos conocidos.
`crates/rorschach-core/src/nids.rs`: Motor de evaluación NIDS (feeds, botnets, minería de red/procesos, detección de VPN/túneles, allowlist CIDR e historial).
`crates/rorschach-core/src/miner_shield.rs`: Módulo dedicado de firmas de red y procesos de criptominería.
`crates/rorschach-core/src/updater.rs`: Descarga y caché local de feeds de amenazas y verificación de versiones.
`crates/rorschach-gui/src/main.rs`: Integración entre el core y la interfaz Slint, gestión de hilos en segundo plano, caché LAN de 6 horas, notificaciones y filtros.
`crates/rorschach-gui/ui/main.slint` (o `main.slint`): Definición visual de la interfaz (`Detections & NIDS`, `LAN Inventory`, `Threat Feeds`).
---
Requisitos y Compilación
Rust (toolchain estable).
Privilegios de Administrador (Windows) / `root` (Linux): Necesarios únicamente para aplicar o eliminar reglas en el firewall del sistema operativo.
Para compilar todo el workspace en modo release:
```powershell
cargo build --release --workspace
```
El ejecutable principal se genera en:
```text
target/release/rorschach-gui.exe
```
---
Archivos de Datos Locales (Directorio Temporal)
Archivo	Propósito
`rorschach_lan_history.json`	Caché de equipos LAN vistos en las últimas 6 horas.
`rorschach_known_macs.json`	Registro de direcciones MAC conocidas para alertar nuevos dispositivos.
`rorschach_nids_history.json`	Historial persistente de alertas NIDS (hasta 150 entradas).
`rorschach_vpn_baseline.json`	Línea base de interfaces VPN y rutas por defecto (`0.0.0.0/0`).
`rorschach_threat_feed.txt`	Caché local de indicadores de amenazas descargados.
`rorschach_allowlist.txt`	Lista blanca local (IPs, subredes CIDR IPv4 o fragmentos de dominio).
