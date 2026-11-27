use crate::ActiveConnection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NidsAlert {
    pub timestamp: String,
    pub remote_ip: String,
    pub remote_port: String,
    pub resolved_host: String,
    pub severity: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct NidsEvaluation {
    pub alerts: Vec<NidsAlert>,
    pub matched_ips: HashSet<String>,
}

fn threat_feed_cache_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_threat_feed.txt");
    base
}

fn current_unix_timestamp_str() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("TS-{}", secs)
}

fn nids_history_file_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_nids_history.json");
    base
}

/// Carga indicadores (IPs, dominios o fragmentos de URL) desde la caché local descargada
pub fn load_local_threat_indicators() -> Vec<String> {
    let path = threat_feed_cache_path();
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };

    content
        .lines()
        .map(|line| line.trim().to_lowercase())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

fn is_suspicious_port(port: u16) -> Option<&'static str> {
    match port {
        23 => Some("Puerto Telnet (23) sin cifrado"),
        4444 | 5555 | 1337 | 31337 => {
            Some("Puerto frecuentemente asociado a shells/herramientas remotas")
        }
        6660..=6669 => Some("Puerto IRC (6660-6669) común en redes de control C2"),
        _ => None,
    }
}

/// Guarda nuevas alertas en el historial local (máximo 100 eventos recientes)
pub fn append_nids_alerts_history(new_alerts: &[NidsAlert]) {
    if new_alerts.is_empty() {
        return;
    }

    let mut history = load_nids_alerts_history();
    for alert in new_alerts {
        let already_logged = history.iter().any(|h| {
            h.remote_ip == alert.remote_ip
                && h.remote_port == alert.remote_port
                && h.reason == alert.reason
        });
        if !already_logged {
            history.insert(0, alert.clone());
        }
    }

    history.truncate(100);
    if let Ok(json) = serde_json::to_string_pretty(&history) {
        let _ = std::fs::write(nids_history_file_path(), json);
    }
}

/// Lee el historial local de alertas NIDS
pub fn load_nids_alerts_history() -> Vec<NidsAlert> {
    let path = nids_history_file_path();
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<NidsAlert>>(&content).unwrap_or_default()
}

/// Limpia el historial local de alertas NIDS
pub fn clear_nids_alerts_history() -> anyhow::Result<()> {
    let path = nids_history_file_path();
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

/// Analiza conexiones activas contra la caché local de amenazas y heurísticas básicas de red
pub fn evaluate_connections_nids(connections: &[ActiveConnection]) -> NidsEvaluation {
    let indicators = load_local_threat_indicators();
    let mut alerts = Vec::new();
    let mut matched_ips = HashSet::new();
    let mut seen_alert_keys = HashSet::new();
    let now_ts = current_unix_timestamp_str();

    let mut ports_per_ip: HashMap<String, HashSet<String>> = HashMap::new();
    for conn in connections {
        ports_per_ip
            .entry(conn.remote_ip.clone())
            .or_default()
            .insert(conn.remote_port.clone());
    }

    for conn in connections {
        let ip_lower = conn.remote_ip.to_lowercase();
        let host_lower = conn.resolved_host.to_lowercase();

        let feed_match = indicators.iter().any(|ind| {
            !ind.is_empty()
                && ind != "sin registro ptr inverso"
                && (ip_lower == *ind
                    || (!host_lower.starts_with("sin registro") && host_lower.contains(ind))
                    || ind.contains(&ip_lower))
        });

        if feed_match {
            matched_ips.insert(conn.remote_ip.clone());
            let key = format!("feed:{}", conn.remote_ip);
            if seen_alert_keys.insert(key) {
                alerts.push(NidsAlert {
                    timestamp: now_ts.clone(),
                    remote_ip: conn.remote_ip.clone(),
                    remote_port: conn.remote_port.clone(),
                    resolved_host: conn.resolved_host.clone(),
                    severity: "ALTA".to_string(),
                    reason: "Coincidencia con indicador en base local de amenazas".to_string(),
                });
            }
        }

        if let Ok(port_num) = conn.remote_port.parse::<u16>() {
            if let Some(port_reason) = is_suspicious_port(port_num) {
                let key = format!("port:{}:{}", conn.remote_ip, conn.remote_port);
                if seen_alert_keys.insert(key) {
                    alerts.push(NidsAlert {
                        timestamp: now_ts.clone(),
                        remote_ip: conn.remote_ip.clone(),
                        remote_port: conn.remote_port.clone(),
                        resolved_host: conn.resolved_host.clone(),
                        severity: "MEDIA".to_string(),
                        reason: port_reason.to_string(),
                    });
                }
            }
        }

        if let Some(ports) = ports_per_ip.get(&conn.remote_ip) {
            if ports.len() >= 4 {
                let key = format!("multiport:{}", conn.remote_ip);
                if seen_alert_keys.insert(key) {
                    alerts.push(NidsAlert {
                        timestamp: now_ts.clone(),
                        remote_ip: conn.remote_ip.clone(),
                        remote_port: conn.remote_port.clone(),
                        resolved_host: conn.resolved_host.clone(),
                        severity: "MEDIA".to_string(),
                        reason: format!(
                            "Múltiples puertos ({}) activos hacia la misma IP externa",
                            ports.len()
                        ),
                    });
                }
            }
        }
    }

    append_nids_alerts_history(&alerts);

    NidsEvaluation {
        alerts,
        matched_ips,
    }
}