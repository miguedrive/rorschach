# Rorschach NIDS

Sistema de Detección de Intrusos en Red (NIDS) de código abierto (**GPLv3**) escrito en **Rust** con interfaz gráfica en **Slint**, enfocado en el monitoreo continuo de conexiones salientes, detección de minería oculta (cryptominers), actividad de bots/C2 y descubrimiento de dispositivos en la red local (LAN).

## Características principales

* **Monitor NIDS en tiempo real:** Análisis periódico automático (cada 10 segundos) y bajo demanda de conexiones externas activas, con resolución PTR inversa, historial local de alertas y notificación dedicada ante detecciones de minería.
* **Detección anti-minería y bots:** Evaluación de puertos Stratum/minería habituales, nombres de host asociados a pools o infraestructura C2, comportamientos multi-puerto anómalos y procesos locales conocidos de minería.
* **Inventario LAN y acciones de firewall:** Descubrimiento de equipos en la subred local y bloqueo/desbloqueo de IPs desde la interfaz.
* **Inteligencia de amenazas mediante feeds públicos gratuitos:** Sincronización de indicadores en caché local sin requerir claves de API de pago.

## Feeds de inteligencia de amenazas

La sincronización de feeds utiliza listas públicas y gratuitas de la comunidad:

* **Blocklist.de:** Listas de IPs reportadas por ataques activos y bots/IRC-bots.
* **SSLBL (`abuse.ch`):** Lista de direcciones IP asociadas a servidores C2 y certificados maliciosos.
* **Feodo Tracker (`abuse.ch`):** Lista de servidores C2 de botnets.
* **URLhaus (`abuse.ch`):** Indicadores activos vinculados a distribución de malware y botnets.

## Ejecución en desarrollo

Desde la raíz del workspace:

```powershell
cargo run -p rorschach-gui