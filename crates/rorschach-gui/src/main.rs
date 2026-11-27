use image::{ImageBuffer, Rgba};
use rorschach_core::{
    allowlist_file_path, cached_indicators_count, clear_nids_alerts_history,
    evaluate_network_nids, list_active_connections, load_allowlist_entries,
    load_nids_alerts_history, scan_local_network, sync_free_threat_feed_with_progress,
    sync_known_devices, toggle_device_block, ActiveConnection, NetworkDevice, NidsAlert,
};
use slint::{Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, Timer, TimerMode, VecModel};
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

slint::include_modules!();

struct NidsCyclePayload {
    all_conns: Vec<ActiveConnection>,
    flagged_ips: HashSet<String>,
    alerts: Vec<NidsAlert>,
    summary_text: String,
    history: Vec<NidsAlert>,
    scan_stamp: String,
    miner_alert_active: bool,
    miner_banner_text: String,
}

struct SyncTick {
    ratio: f32,
    speed_str: String,
    status_line: String,
}

struct SyncFinish {
    progress: f32,
    speed_text: String,
    status_text: String,
    indicators_count: Option<i32>,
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

fn build_filtered_connections(
    list: &[ActiveConnection],
    flagged_ips: &HashSet<String>,
    filter_mode: i32,
) -> ModelRc<UiConnection> {
    let ui_list: Vec<UiConnection> = list
        .iter()
        .filter(|c| {
            let has_threat = flagged_ips.contains(&c.remote_ip);
            match filter_mode {
                1 => c.state.eq_ignore_ascii_case("ESTABLISHED"),
                2 => c.state.eq_ignore_ascii_case("TIME_WAIT"),
                3 => has_threat || c.blocked,
                _ => true,
            }
        })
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

fn to_ui_nids_alerts(list: &[NidsAlert]) -> ModelRc<UiNidsAlertItem> {
    let ui_list: Vec<UiNidsAlertItem> = list
        .iter()
        .map(|a| UiNidsAlertItem {
            timestamp: a.timestamp.clone().into(),
            category: a.category.clone().into(),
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

fn send_system_notification(title: &str, body: &str) {
    let safe_title = title.replace('\'', " ");
    let safe_body = body.replace('\'', " ");

    std::thread::spawn(move || {
        #[cfg(target_os = "windows")]
        {
            let script = format!(
                "$t = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
                 $t.GetElementsByTagName('text')[0].AppendChild($t.CreateTextNode('{0}')) | Out-Null; \
                 $t.GetElementsByTagName('text')[1].AppendChild($t.CreateTextNode('{1}')) | Out-Null; \
                 $n = [Windows.UI.Notifications.ToastNotification]::new($t); \
                 [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Rorschach NIDS').Show($n);",
                safe_title, safe_body
            );
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
                .output();
        }

        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("notify-send")
                .args(["-u", "critical", &safe_title, &safe_body])
                .output();
        }
    });
}

fn launch_nids_scan_cycle(
    ui: &MainWindow,
    scan_in_flight: &Arc<AtomicBool>,
    notified_items: &Arc<Mutex<HashSet<String>>>,
    latest_conns: &Arc<Mutex<Vec<ActiveConnection>>>,
    latest_flagged: &Arc<Mutex<HashSet<String>>>,
) {
    if scan_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let flag_clone = Arc::clone(scan_in_flight);
    let notified_clone = Arc::clone(notified_items);
    let conns_store = Arc::clone(latest_conns);
    let flagged_store = Arc::clone(latest_flagged);
    let ui_after = ui.as_weak();

    std::thread::spawn(move || {
        let all_conns = list_active_connections();
        let nids_eval = evaluate_network_nids(&all_conns);

        let mut flagged_ips = nids_eval.matched_ips;
        for alert in &nids_eval.alerts {
            if let Some(ref bip) = alert.blockable_ip {
                flagged_ips.insert(bip.clone());
            }
        }

        let miner_alerts: Vec<&NidsAlert> = nids_eval
            .alerts
            .iter()
            .filter(|a| a.category.starts_with("MINERÍA"))
            .collect();

        let miner_alert_active = !miner_alerts.is_empty();
        let miner_banner_text = if miner_alert_active {
            let m0 = miner_alerts[0];
            format!(
                "¡MINERO DETECTADO! [{}] {} ({}) — {}",
                m0.category, m0.remote_ip, m0.remote_port, m0.reason
            )
        } else {
            String::new()
        };

        if let Ok(mut seen) = notified_clone.lock() {
            for alert in &nids_eval.alerts {
                let is_critical =
                    alert.category.starts_with("MINERÍA") || alert.category.starts_with("BOT");
                if is_critical {
                    let key = format!("{}:{}:{}", alert.category, alert.remote_ip, alert.remote_port);
                    if seen.insert(key) {
                        let title = if alert.category.starts_with("MINERÍA") {
                            "Rorschach NIDS: Posible Minero"
                        } else {
                            "Rorschach NIDS: Botnet / Amenaza"
                        };
                        let detail = format!(
                            "[{}] {}:{} — {}",
                            alert.category, alert.remote_ip, alert.remote_port, alert.reason
                        );
                        send_system_notification(title, &detail);
                    }
                }
            }
        }

        let alerts_count = nids_eval.alerts.len();
        let summary_text = if alerts_count == 0 {
            format!(
                "NIDS activo • {} conexiones externas analizadas sin indicios de bots, ataques ni minería.",
                all_conns.len()
            )
        } else {
            let first = &nids_eval.alerts[0];
            format!(
                "ALERTA NIDS ({}): [{}] {} ({}) — {}",
                alerts_count, first.category, first.remote_ip, first.remote_port, first.reason
            )
        };

        let history = load_nids_alerts_history();
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() % 86400)
            .unwrap_or(0);
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;

        if let Ok(mut guard) = conns_store.lock() {
            *guard = all_conns.clone();
        }
        if let Ok(mut guard) = flagged_store.lock() {
            *guard = flagged_ips.clone();
        }

        let payload = NidsCyclePayload {
            all_conns,
            flagged_ips,
            alerts: nids_eval.alerts,
            summary_text,
            history,
            scan_stamp: format!("Último ciclo UTC: {:02}:{:02}:{:02}", h, m, s),
            miner_alert_active,
            miner_banner_text,
        };

        flag_clone.store(false, Ordering::SeqCst);

        let _ = slint::invoke_from_event_loop(move || {
            if let Some(u) = ui_after.upgrade() {
                let filter_mode = u.get_connection_filter();
                u.set_nids_alerts_count(payload.alerts.len() as i32);
                u.set_nids_summary_text(payload.summary_text.into());
                u.set_active_alerts(to_ui_nids_alerts(&payload.alerts));
                u.set_connections(build_filtered_connections(
                    &payload.all_conns,
                    &payload.flagged_ips,
                    filter_mode,
                ));
                u.set_nids_history(to_ui_nids_alerts(&payload.history));
                u.set_last_scan_label(payload.scan_stamp.into());
                u.set_miner_alert_active(payload.miner_alert_active);
                u.set_miner_banner_text(payload.miner_banner_text.into());
            }
        });
    });
}

fn main() -> anyhow::Result<()> {
    let ui = MainWindow::new()?;
    apply_window_icon(&ui);

    let cached_count = cached_indicators_count();
    ui.set_threat_indicators_count(cached_count as i32);
    ui.set_nids_history(to_ui_nids_alerts(&load_nids_alerts_history()));

    let allow_entries = load_allowlist_entries();
    let allow_path = allowlist_file_path();
    ui.set_allowlist_count(allow_entries.len() as i32);
    ui.set_allowlist_path_text(allow_path.display().to_string().into());

    let initial_devices = scan_local_network().unwrap_or_default();
    let _ = sync_known_devices(&initial_devices);
    ui.set_devices(to_ui_devices(&initial_devices));

    let scan_in_flight = Arc::new(AtomicBool::new(false));
    let notified_items = Arc::new(Mutex::new(HashSet::<String>::new()));
    let latest_conns = Arc::new(Mutex::new(Vec::<ActiveConnection>::new()));
    let latest_flagged = Arc::new(Mutex::new(HashSet::<String>::new()));

    launch_nids_scan_cycle(
        &ui,
        &scan_in_flight,
        &notified_items,
        &latest_conns,
        &latest_flagged,
    );

    let monitor_timer = Timer::default();
    let ui_timer_weak = ui.as_weak();
    let flag_timer = Arc::clone(&scan_in_flight);
    let notified_timer = Arc::clone(&notified_items);
    let conns_timer = Arc::clone(&latest_conns);
    let flagged_timer = Arc::clone(&latest_flagged);
    monitor_timer.start(TimerMode::Repeated, Duration::from_secs(10), move || {
        if let Some(u) = ui_timer_weak.upgrade() {
            if u.get_shield_enabled() && u.get_auto_monitor_enabled() {
                launch_nids_scan_cycle(
                    &u,
                    &flag_timer,
                    &notified_timer,
                    &conns_timer,
                    &flagged_timer,
                );
            }
        }
    });

    let ui_weak = ui.as_weak();
    let flag_manual = Arc::clone(&scan_in_flight);
    let notified_manual = Arc::clone(&notified_items);
    let conns_manual = Arc::clone(&latest_conns);
    let flagged_manual = Arc::clone(&latest_flagged);
    ui.on_refresh_nids(move || {
        if let Some(u) = ui_weak.upgrade() {
            let entries = load_allowlist_entries();
            u.set_allowlist_count(entries.len() as i32);
            launch_nids_scan_cycle(
                &u,
                &flag_manual,
                &notified_manual,
                &conns_manual,
                &flagged_manual,
            );
        }
    });

    let ui_weak = ui.as_weak();
    let conns_filter = Arc::clone(&latest_conns);
    let flagged_filter = Arc::clone(&latest_flagged);
    ui.on_set_connection_filter(move |mode| {
        if let Some(u) = ui_weak.upgrade() {
            u.set_connection_filter(mode);
            let conns = conns_filter.lock().map(|g| g.clone()).unwrap_or_default();
            let flagged = flagged_filter.lock().map(|g| g.clone()).unwrap_or_default();
            u.set_connections(build_filtered_connections(&conns, &flagged, mode));
        }
    });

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
                            format!("Nuevo dispositivo en LAN: {}", new_devs.join(", ")).into(),
                        );
                    }
                }
                Err(e) => {
                    ui.set_feedback_is_error(true);
                    ui.set_feedback_message(format!("Error al escanear LAN: {}", e).into());
                }
            }
        }
    });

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

    let ui_weak = ui.as_weak();
    ui.on_sync_updates(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_updating_feeds(true);
            ui.set_download_progress(0.05);
            ui.set_download_speed_text("0.0 KB/s".into());
            ui.set_update_status_text("Conectando a feeds de amenazas...".into());

            let (tx_tick, rx_tick) = mpsc::channel::<SyncTick>();
            let (tx_done, rx_done) = mpsc::channel::<SyncFinish>();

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
                                0.45
                            }
                        } else {
                            ((kb / 400.0).min(0.92)).max(0.1) as f32
                        };

                        let status_line = if prog.bytes_downloaded > 0 {
                            format!(
                                "{} • {:.1} KB descargados • {}",
                                prog.phase_label, kb, speed_str
                            )
                        } else {
                            prog.phase_label
                        };

                        let _ = tx_tick.send(SyncTick {
                            ratio,
                            speed_str,
                            status_line,
                        });
                    })
                    .await
                });

                let finish = match result {
                    Ok((count, source)) => SyncFinish {
                        progress: 1.0,
                        speed_text: "Completado".to_string(),
                        status_text: format!(
                            "Base sincronizada ({}): {} indicadores activos guardados localmente.",
                            source, count
                        ),
                        indicators_count: Some(count as i32),
                    },
                    Err(e) => SyncFinish {
                        progress: 0.0,
                        speed_text: "Error".to_string(),
                        status_text: format!("Error al sincronizar feeds: {}", e),
                        indicators_count: None,
                    },
                };
                let _ = tx_done.send(finish);
            });

            let progress_timer = Rc::new(Timer::default());
            let timer_ref = Rc::clone(&progress_timer);
            let ui_poll = ui.as_weak();
            progress_timer.start(TimerMode::Repeated, Duration::from_millis(120), move || {
                if let Some(u) = ui_poll.upgrade() {
                    while let Ok(tick) = rx_tick.try_recv() {
                        u.set_download_progress(tick.ratio);
                        u.set_download_speed_text(tick.speed_str.into());
                        u.set_update_status_text(tick.status_line.into());
                    }
                    if let Ok(done) = rx_done.try_recv() {
                        u.set_updating_feeds(false);
                        u.set_download_progress(done.progress);
                        u.set_download_speed_text(done.speed_text.into());
                        u.set_update_status_text(done.status_text.into());
                        if let Some(cnt) = done.indicators_count {
                            u.set_threat_indicators_count(cnt);
                        }
                        timer_ref.stop();
                    }
                } else {
                    timer_ref.stop();
                }
            });
        }
    });

    let ui_weak = ui.as_weak();
    ui.on_block_remote_ip(move |index| {
        if let Some(ui) = ui_weak.upgrade() {
            let model = ui.get_connections();
            if let Some(mut conn) = model.row_data(index as usize) {
                match toggle_device_block(&conn.remote_ip, conn.blocked) {
                    Ok(new_blocked_state) => {
                        conn.blocked = new_blocked_state;
                        model.set_row_data(index as usize, conn.clone());
                        ui.set_feedback_is_error(false);
                        let msg = if new_blocked_state {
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

    let ui_weak = ui.as_weak();
    ui.on_clear_nids_history(move || {
        if let Some(ui) = ui_weak.upgrade() {
            let _ = clear_nids_alerts_history();
            ui.set_nids_history(to_ui_nids_alerts(&[]));
        }
    });

    ui.run()?;
    Ok(())
}