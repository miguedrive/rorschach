
# Rorschach

**Rorschach** es una herramienta de escritorio **libre, gratuita y de código abierto (GPLv3)** escrita en **Rust** con interfaz en **Slint**, enfocada en el monitoreo de red local (LAN), detección de conexiones externas/NIDS y verificación de archivos mediante hashes SHA256.

## Características actuales

* **Estado y Red (LAN):** Inventario de dispositivos conectados (IP, MAC, hostname y clasificación), detección de dispositivos nuevos y control de bloqueo/desbloqueo vía firewall.
* **Actualizaciones e Inteligencia de Amenazas:** Descarga y caché local de feeds públicos y gratuitos de amenazas con seguimiento de progreso y velocidad de descarga en vivo.
* **Conexiones Activas y NIDS:** Listado de conexiones TCP externas con resolución DNS inversa (PTR), evaluación pasiva contra indicadores locales y detección de señales anómalas (puertos sensibles o múltiples puertos hacia un mismo destino).
* **Verificador SHA256 (Modo avanzado):** Cálculo local del hash SHA256 sin subir archivos privados y cruce contra caché local y bases de consulta de hashes.

## Estructura del workspace

* `crates/rorschach-core`: Lógica principal, escaneo de red, motor NIDS, verificación SHA256 y sincronización de feeds.
* `crates/rorschach-gui`: Interfaz gráfica de escritorio construida con Slint.

## Compilación y ejecución

Requisitos: **Rust** (`cargo` y `rustc`) instalados.

```bash
cargo run -p rorschach-gui