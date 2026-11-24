use crate::ActiveConnection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NidsAlert {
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
        4444 | 5555 | 1337 | 31337 => Some("Puerto frecuentemente asociado a shells/herramientas remotas"),
        6660..=6669 => Some("Puerto IRC (6660-6669) común en redes de control C2"),
        _ => None,
    }
}

/// Analiza conexiones activas contra la caché local de amenazas y heurísticas básicas de red
pub fn evaluate_connections_nids(connections: &[ActiveConnection]) -> NidsEvaluation {
    let indicators = load_local_threat_indicators();
    let mut alerts = Vec::new();
    let mut matched_ips = HashSet::new();
    let mut seen_alert_keys = HashSet::new();

    // Contar cuántos puertos distintos contactan cada IP remota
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

    NidsEvaluation {
        alerts,
        matched_ips,
    }
}