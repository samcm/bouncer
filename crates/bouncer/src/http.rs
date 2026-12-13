use anyhow::{Context, bail};
use std::sync::Once;
use std::time::Duration;

pub fn install_crypto_provider() {
    static PROVIDER: Once = Once::new();
    PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

pub fn client(timeout: Duration) -> anyhow::Result<reqwest::Client> {
    install_crypto_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .context("failed to build HTTP client")
}

pub struct CappedBody {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

pub async fn read_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<CappedBody> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("failed to read response body")? {
        let room = max_bytes - bytes.len();
        if chunk.len() > room {
            bytes.extend_from_slice(&chunk[..room]);
            return Ok(CappedBody {
                bytes,
                truncated: true,
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(CappedBody {
        bytes,
        truncated: false,
    })
}

pub async fn read_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<T> {
    let body = read_capped(resp, max_bytes).await?;
    if body.truncated {
        bail!("response exceeded {max_bytes} bytes");
    }
    serde_json::from_slice(&body.bytes).context("response is not the expected JSON")
}

pub fn truncate_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}
