use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub bytes_downloaded: u64,
    pub total_bytes: Option<u64>,
    pub speed_kbps: f64,
    pub phase_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedStatus {
    pub total_indicators: usize,
    pub last_updated: String,
    pub app_update_available: Option<String>,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
}

fn threat_feed_cache_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_threat_feed.txt");
    base
}

async fn try_download_feed<F>(
    client: &reqwest::Client,
    url: &str,
    source_name: &str,
    on_progress: &mut F,
) -> Result<Vec<String>>
where
    F: FnMut(DownloadProgress) + Send,
{
    on_progress(DownloadProgress {
        bytes_downloaded: 0,
        total_bytes: None,
        speed_kbps: 0.0,
        phase_label: format!("Consultando {}...", source_name),
    });

    let mut resp = client.get(url).send().await?;

    if !resp.status().is_success() {
        return Err(anyhow!(
            "{} respondió con HTTP {}",
            source_name,
            resp.status()
        ));
    }

    let total_bytes = resp.content_length();
    let mut bytes_downloaded: u64 = 0;
    let mut buffer: Vec<u8> = Vec::new();
    let start = Instant::now();
    let mut last_ui_report = Instant::now();

    while let Some(chunk) = resp.chunk().await? {
        bytes_downloaded += chunk.len() as u64;
        buffer.extend_from_slice(&chunk);

        if last_ui_report.elapsed().as_millis() >= 120 {
            let elapsed_secs = start.elapsed().as_secs_f64().max(0.05);
            let speed_kbps = (bytes_downloaded as f64 / 1024.0) / elapsed_secs;
            on_progress(DownloadProgress {
                bytes_downloaded,
                total_bytes,
                speed_kbps,
                phase_label: format!("Recibiendo datos de {}...", source_name),
            });
            last_ui_report = Instant::now();
        }
    }

    let elapsed_secs = start.elapsed().as_secs_f64().max(0.05);
    let speed_kbps = (bytes_downloaded as f64 / 1024.0) / elapsed_secs;
    on_progress(DownloadProgress {
        bytes_downloaded,
        total_bytes,
        speed_kbps,
        phase_label: format!("Procesando indicadores de {}...", source_name),
    });

    let body = String::from_utf8_lossy(&buffer);
    let indicators: Vec<String> = body
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect();

    if indicators.is_empty() {
        return Err(anyhow!("{} devolvió una lista vacía.", source_name));
    }

    Ok(indicators)
}

/// Descarga feeds gratuitos de Abuse.ch con timeouts controlados y respaldo automático
pub async fn sync_free_threat_feed_with_progress<F>(mut on_progress: F) -> Result<(usize, String)>
where
    F: FnMut(DownloadProgress) + Send,
{
    let client = reqwest::Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Rorschach-Shield/0.1")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .build()?;

    let sources = [
        ("https://urlhaus.abuse.ch/downloads/text_online/", "URLhaus"),
        ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Feodo Tracker"),
    ];

    let mut last_err = anyhow!("No se pudo contactar a ningún feed gratuito.");

    for (url, name) in sources {
        match try_download_feed(&client, url, name, &mut on_progress).await {
            Ok(indicators) => {
                let count = indicators.len();
                let cache_path = threat_feed_cache_path();
                std::fs::write(&cache_path, indicators.join("\n"))?;
                return Ok((count, name.to_string()));
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    Err(last_err)
}

pub async fn sync_free_threat_feed() -> Result<usize> {
    let (count, _) = sync_free_threat_feed_with_progress(|_| {}).await?;
    Ok(count)
}

pub fn cached_indicators_count() -> usize {
    let cache_path = threat_feed_cache_path();
    if let Ok(content) = std::fs::read_to_string(cache_path) {
        content.lines().filter(|l| !l.trim().is_empty()).count()
    } else {
        0
    }
}

pub async fn check_github_release(repo_slug: &str, current_version: &str) -> Result<Option<String>> {
    if repo_slug.trim().is_empty() || repo_slug.contains("tu-usuario") {
        return Ok(None);
    }

    let client = reqwest::Client::builder()
        .user_agent("Rorschach-Shield/0.1")
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(8))
        .build()?;

    let url = format!("https://api.github.com/repos/{}/releases/latest", repo_slug);
    let resp = client.get(&url).send().await?;

    if !resp.status().is_success() {
        return Ok(None);
    }

    let release: GithubRelease = resp.json().await?;
    let remote = release.tag_name.trim_start_matches('v');
    let local = current_version.trim_start_matches('v');

    if remote != local {
        Ok(Some(release.tag_name))
    } else {
        Ok(None)
    }
}