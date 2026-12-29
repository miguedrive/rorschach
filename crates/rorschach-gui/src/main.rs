#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
mod firewall;
mod link_type;

use firewall::{is_elevated, is_ip_blocked, set_ip_blocked};
use image::{ImageBuffer, Rgba};
use link_type::{infer_link_type, lookup_mac_vendor};
use rorschach_core::{
    allowlist_file_path, cached_indicators_count, clear_nids_alerts_history,
    evaluate_network_nids, list_active_connections, load_allowlist_entries,
    load_nids_alerts_history, scan_local_network_streaming, sync_free_threat_feed_with_progress,
    sync_known_devices, ActiveConnection, NetworkDevice, NidsAlert,
};
use serde::{Deserialize, Serialize};
use slint::{Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, Timer, TimerMode, VecModel};
use std::collections::{HashMap, HashSet};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

slint::include_modules!();

struct NidsCyclePayload {
    all_conns: Vec<ActiveConnection>,
    flagged_ips: HashSet<String>,
    blocked_ips: HashSet<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedLanEntry {
    ip: String,
    mac: String,
    hostname: String,
    device_type: String,
    is_gateway: bool,
    blocked: bool,
    last_seen_epoch: u64,
}

impl CachedLanEntry {
    fn from_device(dev: &NetworkDevice, last_seen_epoch: u64) -> Self {
        Self {
            ip: dev.ip.clone(),
            mac: dev.mac.clone(),
            hostname: dev.hostname.clone(),
            device_type: dev.device_type.clone(),
            is_gateway: dev.is_gateway,
            blocked: dev.blocked,
            last_seen_epoch,
        }
    }

    fn into_device(self) -> NetworkDevice {
        NetworkDevice {
            ip: self.ip,
            mac: self.mac,
            hostname: self.hostname,
            device_type: self.device_type,
            is_gateway: self.is_gateway,
            blocked: self.blocked,
        }
    }
}

fn lan_history_cache_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_lan_history.json");
    base
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn local_primary_ipv4() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:53").ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

#[cfg(target_os = "linux")]
fn detect_self_is_wifi() -> Option<bool> {
    let local_ip = local_primary_ipv4()?;
    let output = std::process::Command::new("ip")
        .args(["-o", "-4", "addr", "show"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);

    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 && parts[3].starts_with(&format!("{}/", local_ip)) {
            let iface = parts[1];
            let wireless_dir = format!("/sys/class/net/{}/wireless", iface);
            let is_wifi = std::path::Path::new(&wireless_dir).exists()
                || iface.starts_with("wl")
                || iface.starts_with("wlan");
            return Some(is_wifi);
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn detect_self_is_wifi() -> Option<bool> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let output = std::process::Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    if stdout.contains("state") && stdout.contains("connected") {
        Some(true)
    } else {
        Some(false)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn detect_self_is_wifi() -> Option<bool> {
    None
}

fn load_recent_lan_cache() -> HashMap<String, CachedLanEntry> {
    const WINDOW_SECS: u64 = 6 * 3600;
    let now = now_epoch_secs();
    let path = lan_history_cache_path();

    std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<CachedLanEntry>>(&raw).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| now.saturating_sub(entry.last_seen_epoch) <= WINDOW_SECS)
        .map(|entry| (entry.ip.clone(), entry))
        .collect()
}

fn save_recent_lan_cache(cache: &HashMap<String, CachedLanEntry>) {
    let persisted: Vec<CachedLanEntry> = cache.values().cloned().collect();
    if let Ok(json) = serde_json::to_string_pretty(&persisted) {
        let _ = std::fs::write(lan_history_cache_path(), json);
    }
}

fn collect_blocked_set(ips: impl IntoIterator<Item = String>) -> HashSet<String> {
    let mut blocked = HashSet::new();
    for ip in ips {
        if is_ip_blocked(&ip) {
            blocked.insert(ip);
        }
    }
    blocked
}

fn build_sorted_lan_list(
    cache: &HashMap<String, CachedLanEntry>,
    online_ips: &HashSet<String>,
) -> Vec<(NetworkDevice, bool)> {
    let mut merged: Vec<(NetworkDevice, bool)> = cache
        .values()
        .map(|entry| (entry.clone().into_device(), online_ips.contains(&entry.ip)))
        .collect();
    merged.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.ip.cmp(&b.0.ip)));
    merged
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

fn to_ui_devices(
    list: &[(NetworkDevice, bool)],
    self_is_wifi: Option<bool>,
    wireless_macs: Option<&HashSet<String>>,
) -> ModelRc<UiDevice> {
    let ui_list: Vec<UiDevice> = list
        .iter()
        .map(|(d, online)| {
            let is_self = d.device_type == "Este Equipo (Local)";
            let vendor = lookup_mac_vendor(&d.mac);
            let link = infer_link_type(
                &d.mac,
                &d.hostname,
                &d.device_type,
                d.is_gateway,
                is_self,
                self_is_wifi,
                wireless_macs,
                true,
            );
            UiDevice {
                ip: d.ip.clone().into(),
                mac: d.mac.clone().into(),
                vendor: vendor.into(),
                hostname: d.hostname.clone().into(),
                label: d.device_type.clone().into(),
                link_type: link.as_ui_str().into(),
                is_gateway: d.is_gateway,
                is_self,
                blocked: d.blocked,
                online: *online,
            }
        })
        .collect();
    ModelRc::from(Rc::new(VecModel::from(ui_list)))
}

fn build_filtered_connections(
    list: &[ActiveConnection],
    flagged_ips: &HashSet<String>,
    blocked_ips: &HashSet<String>,
    filter_mode: i32,
) -> ModelRc<UiConnection> {
    let ui_list: Vec<UiConnection> = list
        .iter()
        .filter(|c| {
            let has_threat = flagged_ips.contains(&c.remote_ip);
            let is_blk = c.blocked || blocked_ips.contains(&c.remote_ip);
            match filter_mode {
                1 => c.state.eq_ignore_ascii_case("ESTABLISHED"),
                2 => c.state.eq_ignore_ascii_case("TIME_WAIT"),
                3 => has_threat || is_blk,
                _ => true,
            }
        })
        .map(|c| {
            let is_blk = c.blocked || blocked_ips.contains(&c.remote_ip);
            UiConnection {
                local_addr: c.local_addr.clone().into(),
                remote_ip: c.remote_ip.clone().into(),
                remote_port: c.remote_port.clone().into(),
                resolved_host: c.resolved_host.clone().into(),
                state: c.state.clone().into(),
                blocked: is_blk,
                threat_match: flagged_ips.contains(&c.remote_ip),
            }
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
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
                .creation_flags(CREATE_NO_WINDOW)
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

fn launch_lan_scan_cycle(
    ui: &MainWindow,
    lan_in_flight: &Arc<AtomicBool>,
    protected_arc: &Arc<Mutex<HashSet<String>>>,
    self_is_wifi: Option<bool>,
    is_initial: bool,
) {
    if lan_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let flag_clone = Arc::clone(lan_in_flight);
    let protected_clone = Arc::clone(protected_arc);
    let ui_after = ui.as_weak();

    std::thread::spawn(move || {
        let mut cache = load_recent_lan_cache();
        let mut online_ips = HashSet::new();
        let mut discovered = Vec::new();
        let mut protected_additions = Vec::new();

        if !cache.is_empty() {
            let blocked_cached = collect_blocked_set(cache.keys().cloned());
            for (ip, entry) in cache.iter_mut() {
                if blocked_cached.contains(ip) {
                    entry.blocked = true;
                }
            }
            let initial_merged = build_sorted_lan_list(&cache, &online_ips);
            let ui_seed = ui_after.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_seed.upgrade() {
                    u.set_devices(to_ui_devices(&initial_merged, self_is_wifi, None));
                }
            });
        }

        let scan_res = scan_local_network_streaming(
            |dev| {
                let now = now_epoch_secs();
                online_ips.insert(dev.ip.clone());
                if dev.is_gateway || dev.device_type == "Este Equipo (Local)" {
                    protected_additions.push(dev.ip.clone());
                }
                let mut updated = dev.clone();
                if let Some(prev) = cache.get(&dev.ip) {
                    updated.blocked = prev.blocked;
                }
                cache.insert(dev.ip.clone(), CachedLanEntry::from_device(&updated, now));
                discovered.push(updated);

                let merged = build_sorted_lan_list(&cache, &online_ips);
                let ui_tick = ui_after.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_tick.upgrade() {
                        u.set_devices(to_ui_devices(&merged, self_is_wifi, None));
                    }
                });
            },
            |_done, _total, status_msg| {
                let ui_prog = ui_after.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_prog.upgrade() {
                        u.set_feedback_is_error(false);
                        u.set_feedback_message(status_msg.into());
                    }
                });
            },
        );

        let new_devs = sync_known_devices(&discovered).unwrap_or_default();
        let blocked_final = collect_blocked_set(cache.keys().cloned());
        for (ip, entry) in cache.iter_mut() {
            entry.blocked = entry.blocked || blocked_final.contains(ip);
        }
        save_recent_lan_cache(&cache);

        if let Ok(mut guard) = protected_clone.lock() {
            for ip in protected_additions {
                guard.insert(ip);
            }
        }

        let final_merged = build_sorted_lan_list(&cache, &online_ips);
        let scan_err = scan_res.err().map(|e| format!("Error al escanear LAN: {}", e));

        flag_clone.store(false, Ordering::SeqCst);

        let _ = slint::invoke_from_event_loop(move || {
            if let Some(u) = ui_after.upgrade() {
                if let Some(err) = scan_err {
                    u.set_feedback_is_error(true);
                    u.set_feedback_message(err.into());
                    return;
                }
                u.set_devices(to_ui_devices(&final_merged, self_is_wifi, None));
                if !is_initial {
                    if new_devs.is_empty() {
                        u.set_feedback_is_error(false);
                        u.set_feedback_message(
                            "Red local actualizada • Sin dispositivos nuevos.".into(),
                        );
                    } else {
                        u.set_feedback_is_error(true);
                        u.set_feedback_message(
                            format!("Nuevo dispositivo en LAN: {}", new_devs.join(", ")).into(),
                        );
                    }
                }
            }
        });
    });
}

fn launch_nids_scan_cycle(
    ui: &MainWindow,
    scan_in_flight: &Arc<AtomicBool>,
    notified_items: &Arc<Mutex<HashSet<String>>>,
    latest_conns: &Arc<Mutex<Vec<ActiveConnection>>>,
    latest_flagged: &Arc<Mutex<HashSet<String>>>,
    latest_blocked: &Arc<Mutex<HashSet<String>>>,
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
    let blocked_store = Arc::clone(latest_blocked);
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

        let blocked_ips = collect_blocked_set(all_conns.iter().map(|c| c.remote_ip.clone()));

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
                let is_critical = alert.category.starts_with("MINERÍA")
                    || alert.category.starts_with("BOT")
                    || alert.category.starts_with("VPN");
                if is_critical {
                    let key = format!("{}:{}:{}", alert.category, alert.remote_ip, alert.remote_port);
                    if seen.insert(key) {
                        let title = if alert.category.starts_with("MINERÍA") {
                            "Rorschach NIDS: Posible Minero"
                        } else if alert.category.starts_with("VPN") {
                            "Rorschach NIDS: Túnel / VPN Detectada"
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
        let secs = now_epoch_secs() % 86400;
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;

        if let Ok(mut guard) = conns_store.lock() {
            *guard = all_conns.clone();
        }
        if let Ok(mut guard) = flagged_store.lock() {
            *guard = flagged_ips.clone();
        }
        if let Ok(mut guard) = blocked_store.lock() {
            *guard = blocked_ips.clone();
        }

        let payload = NidsCyclePayload {
            all_conns,
            flagged_ips,
            blocked_ips,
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
                    &payload.blocked_ips,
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

    let elevated = is_elevated();
    if !elevated {
        ui.set_feedback_is_error(true);
        ui.set_feedback_message(
            "Sin privilegios de Administrador/root: el bloqueo en firewall fallará.".into(),
        );
    }

    let self_is_wifi = detect_self_is_wifi();

    let mut protected_ips = HashSet::new();
    if let Some(local_ip) = local_primary_ipv4() {
        protected_ips.insert(local_ip);
    }

    let cached_count = cached_indicators_count();
    ui.set_threat_indicators_count(cached_count as i32);
    ui.set_nids_history(to_ui_nids_alerts(&load_nids_alerts_history()));

    let allow_entries = load_allowlist_entries();
    let allow_path = allowlist_file_path();
    ui.set_allowlist_count(allow_entries.len() as i32);
    ui.set_allowlist_path_text(allow_path.display().to_string().into());

    let protected_arc = Arc::new(Mutex::new(protected_ips));
    let lan_in_flight = Arc::new(AtomicBool::new(false));

    let scan_in_flight = Arc::new(AtomicBool::new(false));
    let notified_items = Arc::new(Mutex::new(HashSet::<String>::new()));
    let latest_conns = Arc::new(Mutex::new(Vec::<ActiveConnection>::new()));
    let latest_flagged = Arc::new(Mutex::new(HashSet::<String>::new()));
    let latest_blocked = Arc::new(Mutex::new(HashSet::<String>::new()));

    launch_lan_scan_cycle(&ui, &lan_in_flight, &protected_arc, self_is_wifi, true);
    launch_nids_scan_cycle(
        &ui,
        &scan_in_flight,
        &notified_items,
        &latest_conns,
        &latest_flagged,
        &latest_blocked,
    );

    let monitor_timer = Timer::default();
    let ui_timer_weak = ui.as_weak();
    let flag_timer = Arc::clone(&scan_in_flight);
    let notified_timer = Arc::clone(&notified_items);
    let conns_timer = Arc::clone(&latest_conns);
    let flagged_timer = Arc::clone(&latest_flagged);
    let blocked_timer = Arc::clone(&latest_blocked);
    monitor_timer.start(TimerMode::Repeated, Duration::from_secs(10), move || {
        if let Some(u) = ui_timer_weak.upgrade() {
            if u.get_shield_enabled() && u.get_auto_monitor_enabled() {
                launch_nids_scan_cycle(
                    &u,
                    &flag_timer,
                    &notified_timer,
                    &conns_timer,
                    &flagged_timer,
                    &blocked_timer,
                );
            }
        }
    });

    let ui_weak = ui.as_weak();
    let flag_manual = Arc::clone(&scan_in_flight);
    let notified_manual = Arc::clone(&notified_items);
    let conns_manual = Arc::clone(&latest_conns);
    let flagged_manual = Arc::clone(&latest_flagged);
    let blocked_manual = Arc::clone(&latest_blocked);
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
                &blocked_manual,
            );
        }
    });

    let ui_weak = ui.as_weak();
    let conns_filter = Arc::clone(&latest_conns);
    let flagged_filter = Arc::clone(&latest_flagged);
    let blocked_filter = Arc::clone(&latest_blocked);
    ui.on_set_connection_filter(move |mode| {
        if let Some(u) = ui_weak.upgrade() {
            u.set_connection_filter(mode);
            let conns = conns_filter.lock().map(|g| g.clone()).unwrap_or_default();
            let flagged = flagged_filter.lock().map(|g| g.clone()).unwrap_or_default();
            let blocked = blocked_filter.lock().map(|g| g.clone()).unwrap_or_default();
            u.set_connections(build_filtered_connections(&conns, &flagged, &blocked, mode));
        }
    });

    let ui_weak = ui.as_weak();
    let protected_refresh = Arc::clone(&protected_arc);
    let lan_refresh = Arc::clone(&lan_in_flight);
    ui.on_refresh_network(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_feedback_is_error(false);
            ui.set_feedback_message("Iniciando escaneo progresivo de LAN...".into());
            launch_lan_scan_cycle(&ui, &lan_refresh, &protected_refresh, self_is_wifi, false);
        }
    });

    let ui_weak = ui.as_weak();
    let protected_lan = Arc::clone(&protected_arc);
    let blocked_lan = Arc::clone(&latest_blocked);
    ui.on_toggle_block(move |index| {
        if let Some(ui) = ui_weak.upgrade() {
            let model = ui.get_devices();
            if let Some(mut dev) = model.row_data(index as usize) {
                let protected = protected_lan.lock().map(|g| g.clone()).unwrap_or_default();
                let target_block = !dev.blocked;
                match set_ip_blocked(&dev.ip, target_block, &protected) {
                    Ok(new_blocked_state) => {
                        dev.blocked = new_blocked_state;
                        model.set_row_data(index as usize, dev.clone());
                        if let Ok(mut guard) = blocked_lan.lock() {
                            if new_blocked_state {
                                guard.insert(dev.ip.to_string());
                            } else {
                                guard.remove(dev.ip.as_str());
                            }
                        }
                        ui.set_feedback_is_error(false);
                        let msg = if new_blocked_state {
                            format!("Reglas de firewall activadas para {}.", dev.ip)
                        } else {
                            format!("Reglas de firewall eliminadas para {}.", dev.ip)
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
    let protected_conn = Arc::clone(&protected_arc);
    let blocked_conn = Arc::clone(&latest_blocked);
    ui.on_block_remote_ip(move |index| {
        if let Some(ui) = ui_weak.upgrade() {
            let model = ui.get_connections();
            if let Some(mut conn) = model.row_data(index as usize) {
                let protected = protected_conn.lock().map(|g| g.clone()).unwrap_or_default();
                let target_block = !conn.blocked;
                match set_ip_blocked(&conn.remote_ip, target_block, &protected) {
                    Ok(new_blocked_state) => {
                        conn.blocked = new_blocked_state;
                        model.set_row_data(index as usize, conn.clone());
                        if let Ok(mut guard) = blocked_conn.lock() {
                            if new_blocked_state {
                                guard.insert(conn.remote_ip.to_string());
                            } else {
                                guard.remove(conn.remote_ip.as_str());
                            }
                        }
                        ui.set_feedback_is_error(false);
                        let msg = if new_blocked_state {
                            format!("Reglas de firewall activadas para IP remota {}.", conn.remote_ip)
                        } else {
                            format!("Reglas de firewall eliminadas para IP remota {}.", conn.remote_ip)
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