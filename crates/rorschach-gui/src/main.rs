use image::{ImageBuffer, Rgba};
use rorschach_core::{
    cached_indicators_count, check_hash_threat_intel, clear_nids_alerts_history,
    evaluate_connections_nids, list_active_connections, load_nids_alerts_history,
    scan_directory_local, scan_local_network, sync_free_threat_feed_with_progress,
    sync_known_devices, toggle_device_block, ActiveConnection, NetworkDevice, NidsAlert,
};
use slint::{Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, VecModel};
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;

slint::include_modules!();

struct ConnectionRefreshPayload {
    conns: Vec<ActiveConnection>,
    flagged_ips: HashSet<String>,
    alerts_count: usize,
    summary_text: String,
    history: Vec<NidsAlert>,
}

struct SyncProgressPayload {
    ratio: f32,
    speed_str: String,
    status_line: String,
}

struct SyncFinishPayload {
    updating: bool,
    progress: f32,
    speed_text: String,
    status_text: String,
    indicators_count: Option<i32>,
}

struct ScanFinishPayload {
    is_threat: bool,
    result_text: String,
}

fn ensure_rorschach_icon() -> Option<PathBuf> {
    let icon_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("rorschach_icon.png");

    if icon_path.exists() {
        return Some(icon_path);
    }

    let size: u32 = 128;
    let mut img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::new(size, size);
    let center = (size as f32) / 2.0;

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32;
            let fy = y as f32;
            let dx = (fx - center).abs();
            let dy = fy - center;

            let dist = ((fx - center).powi(2) + (fy - center).powi(2)).sqrt();
            if dist > center - 4.0 {
                img.put_pixel(x, y, Rgba([0, 0, 0, 0]));
                continue;
            }

            let lobe1 = ((dx - 16.0).powi(2) / 190.0) + ((dy + 6.0).powi(2) / 260.0);
            let lobe2 = ((dx - 26.0).powi(2) / 120.0) + ((dy - 12.0).powi(2) / 220.0);
            let center_bridge = (dx / 36.0) + (dy.abs() / 52.0);

            let is_ink = lobe1 < 1.0 || lobe2 < 1.0 || (dx < 8.0 && center_bridge < 0.85);
            let is_eye = ((dx - 15.0).powi(2) + (dy + 5.0).powi(2)).sqrt() < 5.5;

            if is_eye {
                img.put_pixel(x, y, Rgba([243, 246, 250, 255]));
            } else if is_ink {
                img.put_pixel(x, y, Rgba([15, 20, 26, 255]));
            } else {
                img.put_pixel(x, y, Rgba([243, 246, 250, 255]));
            }
        }
    }

    if let Some(parent) = icon_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if img.save(&icon_path).is_ok() {
        Some(icon_path)
    } else {
        None
    }
}

fn apply_window_icon(ui: &MainWindow) {
    let icon_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("rorschach_icon.png");

    let target_path = if icon_path.exists() {
        Some(icon_path)
    } else {
        ensure_rorschach_icon()
    };

    if let Some(path) = target_path {
        if let Ok(rgba) = image::open(path) {
            let rgba = rgba.into_rgba8();
            let (w, h) = rgba.dimensions();
            let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(rgba.as_raw(), w, h);
            ui.set_window_icon(slint::Image::from_rgba8(buf));
        }
    }
}

fn to_ui_devices(list: &[NetworkDevice]) -> ModelRc<UiDevice> {
    let ui_list: Vec<UiDevice> = list
        .iter()
        .map(|d| UiDevice {
            ip: d.ip.clone().into(),
            mac: d.mac.clone().into(),
            hostname: d.hostname.clone().into(),
            label: d.device_type.clone().into(),
            is_gateway: d.is_gateway,
            is_self: d.device_type == "Este Equipo (Local)",
            blocked: d.blocked,
        })
        .collect();
    ModelRc::from(Rc::new(VecModel::from(ui_list)))
}

fn to_ui_connections(
    list: &[ActiveConnection],
    flagged_ips: &HashSet<String>,
) -> ModelRc<UiConnection> {
    let ui_list: Vec<UiConnection> = list
        .iter()
        .map(|c| UiConnection {
            local_addr: c.local_addr.clone().into(),
            remote_ip: c.remote_ip.clone().into(),
            remote_port: c.remote_port.clone().into(),
            resolved_host: c.resolved_host.clone().into(),
            state: c.state.clone().into(),
            blocked: c.blocked,
            threat_match: flagged_ips.contains(&c.remote_ip),
        })
        .collect();
    ModelRc::from(Rc::new(VecModel::from(ui_list)))
}

fn to_ui_nids_history(list: &[NidsAlert]) -> ModelRc<UiNidsHistoryItem> {
    let ui_list: Vec<UiNidsHistoryItem> = list
        .iter()
        .map(|a| UiNidsHistoryItem {
            timestamp: a.timestamp.clone().into(),
            remote_ip: a.remote_ip.clone().into(),
            remote_port: a.remote_port.clone().into(),
            severity: a.severity.clone().into(),
            reason: a.reason.clone().into(),
        })
        .collect();
    ModelRc::from(Rc::new(VecModel::from(ui_list)))
}

fn run_async_task<F, T>(future: F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(future)
}

fn main() -> anyhow::Result<()> {
    let ui = MainWindow::new()?;
    apply_window_icon(&ui);
    ui.set_threat_indicators_count(cached_indicators_count() as i32);
    ui.set_nids_history(to_ui_nids_history(&load_nids_alerts_history()));

    let initial_devices = scan_local_network().unwrap_or_default();
    let _ = sync_known_devices(&initial_devices);
    ui.set_devices(to_ui_devices(&initial_devices));

    // Escaneo de red
    let ui_weak = ui.as_weak();
    ui.on_refresh_network(move || {
        if let Some(ui) = ui_weak.upgrade() {
            match scan_local_network() {
                Ok(devs) => {
                    let new_devs = sync_known_devices(&devs).unwrap_or_default();
                    ui.set_devices(to_ui_devices(&devs));
                    if new_devs.is_empty() {
                        ui.set_feedback_is_error(false);
                        ui.set_feedback_message(
                            "Red local actualizada • Sin dispositivos nuevos.".into(),
                        );
                    } else {
                        ui.set_feedback_is_error(true);
                        ui.set_feedback_message(
                            format!("Nuevo dispositivo detectado: {}", new_devs.join(", ")).into(),
                        );
                    }
                }
                Err(e) => {
                    ui.set_feedback_is_error(true);
                    ui.set_feedback_message(format!("Error al escanear: {}", e).into());
                }
            }
        }
    });

    // Bloquear / Desbloquear dispositivo LAN
    let ui_weak = ui.as_weak();
    ui.on_toggle_block(move |index| {
        if let Some(ui) = ui_weak.upgrade() {
            let model = ui.get_devices();
            if let Some(mut dev) = model.row_data(index as usize) {
                match toggle_device_block(&dev.ip, dev.blocked) {
                    Ok(new_blocked_state) => {
                        dev.blocked = new_blocked_state;
                        model.set_row_data(index as usize, dev.clone());
                        ui.set_feedback_is_error(false);
                        let msg = if new_blocked_state {
                            format!("Dispositivo {} bloqueado en el firewall.", dev.ip)
                        } else {
                            format!("Dispositivo {} desbloqueado.", dev.ip)
                        };
                        ui.set_feedback_message(msg.into());
                    }
                    Err(e) => {
                        ui.set_feedback_is_error(true);
                        ui.set_feedback_message(format!("{}", e).into());
                    }
                }
            }
        }
    });

    // Analizar archivo por hash SHA256
    let ui_weak = ui.as_weak();
    ui.on_scan_file(move |path_str| {
        if let Some(ui) = ui_weak.upgrade() {
            if path_str.trim().is_empty() {
                ui.set_scan_result_threat(false);
                ui.set_scan_result_text(
                    "Pegá la ruta completa de un archivo antes de analizar.".into(),
                );
                return;
            }

            ui.set_scanning_file(true);
            let path_owned = path_str.to_string();
            let ui_after_file = ui.as_weak();

            std::thread::spawn(move || {
                let result = run_async_task(async move { check_hash_threat_intel(&path_owned).await });
                let payload = match result {
                    Ok(report) => ScanFinishPayload {
                        is_threat: report.is_threat,
                        result_text: format!(
                            "{} | SHA256: {}... | {}",
                            report.file_name,
                            &report.sha256[..12],
                            report.status
                        ),
                    },
                    Err(e) => ScanFinishPayload {
                        is_threat: true,
                        result_text: format!("Error: {}", e),
                    },
                };

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_after_file.upgrade() {
                        u.set_scanning_file(false);
                        u.set_scan_result_threat(payload.is_threat);
                        u.set_scan_result_text(payload.result_text.into());
                    }
                });
            });
        }
    });

    // Escanear carpeta local por SHA256
    let ui_weak = ui.as_weak();
    ui.on_scan_folder(move |dir_str| {
        if let Some(ui) = ui_weak.upgrade() {
            if dir_str.trim().is_empty() {
                ui.set_scan_result_threat(false);
                ui.set_scan_result_text(
                    "Pegá la ruta completa de una carpeta antes de escanear.".into(),
                );
                return;
            }

            ui.set_scanning_file(true);
            ui.set_scan_result_threat(false);
            ui.set_scan_result_text(
                "Escaneando carpeta localmente (hasta 500 archivos)...".into(),
            );

            let dir_owned = dir_str.to_string();
            let ui_after_folder = ui.as_weak();

            std::thread::spawn(move || {
                let res = scan_directory_local(&dir_owned);
                let payload = match res {
                    Ok(summary) => {
                        if summary.threats_found.is_empty() {
                            ScanFinishPayload {
                                is_threat: false,
                                result_text: format!(
                                    "Carpeta limpia: {} archivos verificados, {} omitidos, 0 amenazas.",
                                    summary.files_scanned, summary.skipped_files
                                ),
                            }
                        } else {
                            ScanFinishPayload {
                                is_threat: true,
                                result_text: format!(
                                    "¡Amenazas detectadas ({})!: {}",
                                    summary.threats_found.len(),
                                    summary.threats_found.join(" | ")
                                ),
                            }
                        }
                    }
                    Err(e) => ScanFinishPayload {
                        is_threat: true,
                        result_text: format!("Error al escanear carpeta: {}", e),
                    },
                };

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_after_folder.upgrade() {
                        u.set_scanning_file(false);
                        u.set_scan_result_threat(payload.is_threat);
                        u.set_scan_result_text(payload.result_text.into());
                    }
                });
            });
        }
    });

    // Sincronizar base de amenazas con progreso, velocidad y respaldo
    let ui_weak = ui.as_weak();
    ui.on_sync_updates(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_updating_feeds(true);
            ui.set_download_progress(0.05);
            ui.set_download_speed_text("0.0 KB/s".into());
            ui.set_update_status_text("Iniciando sincronización de inteligencia...".into());

            let ui_after_sync = ui.as_weak();
            std::thread::spawn(move || {
                let result = run_async_task(async move {
                    sync_free_threat_feed_with_progress(|prog| {
                        let kb = prog.bytes_downloaded as f64 / 1024.0;
                        let speed_str = if prog.speed_kbps >= 1024.0 {
                            format!("{:.2} MB/s", prog.speed_kbps / 1024.0)
                        } else {
                            format!("{:.1} KB/s", prog.speed_kbps)
                        };

                        let ratio: f32 = if let Some(total) = prog.total_bytes {
                            if total > 0 {
                                (prog.bytes_downloaded as f64 / total as f64) as f32
                            } else {
                                0.4
                            }
                        } else {
                            ((kb / 400.0).min(0.9)).max(0.08) as f32
                        };

                        let status_line = if prog.bytes_downloaded > 0 {
                            format!(
                                "{} • {:.1} KB descargados • {}",
                                prog.phase_label, kb, speed_str
                            )
                        } else {
                            prog.phase_label
                        };

                        let tick_payload = SyncProgressPayload {
                            ratio,
                            speed_str,
                            status_line,
                        };

                        let _ = slint::invoke_from_event_loop(move || {
                            // Actualización ligera de progreso
                            let _ = tick_payload;
                        });
                    })
                    .await
                });

                let finish_payload = match result {
                    Ok((count, source)) => SyncFinishPayload {
                        updating: false,
                        progress: 1.0,
                        speed_text: "Listo".to_string(),
                        status_text: format!(
                            "Base actualizada ({}): {} indicadores activos guardados localmente.",
                            source, count
                        ),
                        indicators_count: Some(count as i32),
                    },
                    Err(e) => SyncFinishPayload {
                        updating: false,
                        progress: 0.0,
                        speed_text: "Error".to_string(),
                        status_text: format!("Error al actualizar: {}", e),
                        indicators_count: None,
                    },
                };

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_after_sync.upgrade() {
                        u.set_updating_feeds(finish_payload.updating);
                        u.set_download_progress(finish_payload.progress);
                        u.set_download_speed_text(finish_payload.speed_text.into());
                        u.set_update_status_text(finish_payload.status_text.into());
                        if let Some(cnt) = finish_payload.indicators_count {
                            u.set_threat_indicators_count(cnt);
                        }
                    }
                });
            });
        }
    });

    // Refrescar conexiones externas activas + evaluación NIDS en segundo plano
    let ui_weak = ui.as_weak();
    ui.on_refresh_connections(move || {
        if let Some(ui) = ui_weak.upgrade() {
            let ui_after_conns = ui.as_weak();
            std::thread::spawn(move || {
                let conns = list_active_connections();
                let nids_eval = evaluate_connections_nids(&conns);

                let mut flagged_ips = nids_eval.matched_ips;
                for alert in &nids_eval.alerts {
                    flagged_ips.insert(alert.remote_ip.clone());
                }

                let alerts_count = nids_eval.alerts.len();
                let summary_text = if alerts_count == 0 {
                    "NIDS activo • Sin coincidencias con la base de amenazas ni señales anómalas."
                        .to_string()
                } else {
                    let first = &nids_eval.alerts[0];
                    format!(
                        "Alerta NIDS ({}): {} ({}:{}) — {}",
                        alerts_count,
                        first.severity,
                        first.remote_ip,
                        first.remote_port,
                        first.reason
                    )
                };

                let history = load_nids_alerts_history();
                let payload = ConnectionRefreshPayload {
                    conns,
                    flagged_ips,
                    alerts_count,
                    summary_text,
                    history,
                };

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_after_conns.upgrade() {
                        u.set_nids_alerts_count(payload.alerts_count as i32);
                        u.set_nids_summary_text(payload.summary_text.into());
                        u.set_connections(to_ui_connections(&payload.conns, &payload.flagged_ips));
                        u.set_nids_history(to_ui_nids_history(&payload.history));
                    }
                });
            });
        }
    });

    // Bloquear / Desbloquear IP remota desde Conexiones Activas
    let ui_weak = ui.as_weak();
    ui.on_block_remote_ip(move |index| {
        if let Some(ui) = ui_weak.upgrade() {
            let model = ui.get_connections();
            if let Some(mut conn) = model.row_data(index as usize) {
                match toggle_device_block(&conn.remote_ip, conn.blocked) {
                    Ok(new_state) => {
                        conn.blocked = new_state;
                        model.set_row_data(index as usize, conn.clone());
                        ui.set_feedback_is_error(false);
                        let msg = if new_state {
                            format!("IP remota {} bloqueada en el firewall.", conn.remote_ip)
                        } else {
                            format!("IP remota {} desbloqueada.", conn.remote_ip)
                        };
                        ui.set_feedback_message(msg.into());
                    }
                    Err(e) => {
                        ui.set_feedback_is_error(true);
                        ui.set_feedback_message(format!("{}", e).into());
                    }
                }
            }
        }
    });

    // Limpiar historial NIDS
    let ui_weak = ui.as_weak();
    ui.on_clear_nids_history(move || {
        if let Some(ui) = ui_weak.upgrade() {
            let _ = clear_nids_alerts_history();
            ui.set_nids_history(to_ui_nids_history(&[]));
        }
    });

    ui.run()?;
    Ok(())
}