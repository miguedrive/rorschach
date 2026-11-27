use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub bytes_downloaded: u64,
    pub total_bytes: Option<u64>,
    pub speed_kbps: f64,
    pub phase_label: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
}

fn threat_feed_cache_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_threat_feed.txt");
    base
}

pub fn cached_indicators_count() -> usize {
    let path = threat_feed_cache_path();
    let Ok(content) = std::fs::read_to_string(path) else {
        return 0;
    };
    content
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .count()
}

pub async fn check_github_release(repo_slug: &str) -> Result<(String, String)> {
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo_slug);
    let client = reqwest::Client::builder()
        .user_agent("Rorschach-NIDS/0.2")
        .timeout(std::time::Duration::from_secs(10))
        .build()?;

    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!("GitHub respondió con estado {}", resp.status()));
    }

    let rel: GitHubRelease = resp.json().await?;
    Ok((rel.tag_name, rel.html_url))
}

async fn download_feed_text<F>(
    client: &reqwest::Client,
    url: &str,
    label: &str,
    on_progress: &mut F,
) -> Result<String>
where
    F: FnMut(DownloadProgress),
{
    on_progress(DownloadProgress {
        bytes_downloaded: 0,
        total_bytes: None,
        speed_kbps: 0.0,
        phase_label: format!("Conectando a {}...", label),
    });

    let start = Instant::now();
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!("{} devolvió HTTP {}", label, resp.status()));
    }

    let total_bytes = resp.content_length();
    let body_bytes = resp.bytes().await?;
    let elapsed_secs = start.elapsed().as_secs_f64().max(0.001);
    let len_u64 = body_bytes.len() as u64;
    let speed_kbps = (len_u64 as f64 / 1024.0) / elapsed_secs;

    on_progress(DownloadProgress {
        bytes_downloaded: len_u64,
        total_bytes,
        speed_kbps,
        phase_label: format!("Descargado {}", label),
    });

    Ok(String::from_utf8_lossy(&body_bytes).to_string())
}

/// Descarga y unifica feeds públicos gratuitos de botnets C2, atacantes y malware
pub async fn sync_free_threat_feed_with_progress<F>(mut on_progress: F) -> Result<(usize, String)>
where
    F: FnMut(DownloadProgress),
{
    let client = reqwest::Client::builder()
        .user_agent("Rorschach-NIDS/0.2")
        .timeout(std::time::Duration::from_secs(20))
        .build()?;

    let sources = [
        (
            "Blocklist.de (Atacantes 48h)",
            "https://lists.blocklist.de/lists/all.txt",
        ),
        (
            "Blocklist.de (Bots / IRC-Bots)",
            "https://lists.blocklist.de/lists/bots.txt",
        ),
        (
            "SSLBL abuse.ch (Botnet C2)",
            "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
        ),
        (
            "Feodo Tracker abuse.ch (Botnet C2)",
            "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        ),
        (
            "URLhaus abuse.ch (Malware/Botnets)",
            "https://urlhaus.abuse.ch/downloads/text_online/",
        ),
    ];

    let mut unique_indicators = HashSet::new();
    let mut ok_sources = Vec::new();

    for (label, url) in sources {
        if let Ok(raw_text) = download_feed_text(&client, url, label, &mut on_progress).await {
            let mut added = 0usize;
            for line in raw_text.lines() {
                let trimmed = line.trim().to_lowercase();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    // Extraer IP limpia si la línea viene en formato IP o IP:puerto
                    let candidate = trimmed.split(':').next().unwrap_or("").trim();
                    if !candidate.is_empty() && unique_indicators.insert(candidate.to_string()) {
                        added += 1;
                    }
                    if unique_indicators.insert(trimmed) {
                        added += 1;
                    }
                }
            }
            if added > 0 {
                ok_sources.push(label);
            }
        }
    }

    if unique_indicators.is_empty() {
        return Err(anyhow!(
            "No se pudo descargar ningún feed público. Verificá tu salida a Internet."
        ));
    }

    let mut sorted_list: Vec<String> = unique_indicators.into_iter().collect();
    sorted_list.sort();

    let count = sorted_list.len();
    let joined = sorted_list.join("\n");
    std::fs::write(threat_feed_cache_path(), joined)?;

    Ok((count, ok_sources.join(" + ")))
}

pub async fn sync_free_threat_feed() -> Result<(usize, String)> {
    sync_free_threat_feed_with_progress(|_| {}).await
}