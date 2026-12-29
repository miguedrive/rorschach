![Rorschach NIDS Banner](./banner-rorschach.png)

# Rorschach NIDS

Sistema de Detección de Intrusos en Red (NIDS) de código abierto (**GPLv3**) escrito en **Rust** con interfaz gráfica en **Slint**, enfocado en el monitoreo continuo de conexiones salientes, detección de minería oculta (cryptomining), identificación de bots/C2 y descubrimiento de dispositivos en la red local (LAN).

## Características principales

* **Monitor NIDS en tiempo real:** Análisis periódico automático y bajo demanda de conexiones externas activas, con resolución PTR inversa, filtros rápidos (`Todas`, `ESTABLISHED`, `TIME_WAIT`, `Con Alerta`), historial local de alertas y notificaciones del sistema ante detecciones críticas de minería o bots/ataques.
* **Detección heurística y feeds de amenazas:** Contraste contra feeds públicos descargados en caché local, palabras clave de pools/botnets, puertos Stratum/IRC/Telnet sospechosos y detección de procesos de minería activos.
* **Lista blanca local (`allowlist`):** Exclusión de IPs, subredes CIDR IPv4 o dominios de confianza mediante `rorschach_allowlist.txt` para reducir falsos positivos.
* **Red Local (LAN) y control de firewall:** Escaneo de dispositivos en la red local, detección de incorporaciones nuevas y bloqueo/desbloqueo desde la interfaz.

## Compilación y ejecución

Desde la raíz del workspace:

```powershell
cargo run -p rorschach-gui