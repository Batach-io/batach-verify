//! Audit a live Batach log over HTTP: check the newest checkpoint's
//! signatures, prove it extends the last one this auditor saw, rebuild the
//! tree from the raw entry tiles, and replay every entry.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use batach_core::entry::{EntryBody, ItemLeaf, SignedEntry};
use batach_log::MemoryTree;
use batach_log::merkle::verify_consistency;
use batach_log::note::{CosignatureVerifier, NoteVerifier, verify_checkpoint};
use batach_log::tiles::{TILE_WIDTH, TilePath, decode_bundle};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::{BatchItems, Finding, Replayer};

/// What the auditor remembers between runs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncState {
    pub log_vkey: Option<String>,
    pub admin_key: Option<String>,
    pub service_key: Option<String>,
    pub witnesses: Vec<String>,
    pub size: u64,
    pub root: Option<String>,
}

impl SyncState {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => Ok(serde_json::from_str(&s)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }
}

pub struct SyncReport {
    pub size: u64,
    pub cosignatures_required: usize,
    pub batches: usize,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}

fn key(b64: &str) -> Result<VerifyingKey> {
    let raw: [u8; 32] = B64
        .decode(b64)?
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&raw)?)
}

async fn get(http: &reqwest::Client, url: &str) -> Result<reqwest::Response> {
    let r = http
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !r.status().is_success() {
        bail!("GET {url}: {}", r.status());
    }
    Ok(r)
}

/// Run one audit. `pin` keeps the keys seen on the first run and refuses
/// to continue if the server later presents different ones.
pub async fn sync(
    http: &reqwest::Client,
    base: &str,
    state: &mut SyncState,
    min_threshold: usize,
) -> Result<SyncReport> {
    let base = base.trim_end_matches('/');
    let mut warnings = Vec::new();
    let keys: serde_json::Value = get(http, &format!("{base}/log/v1/keys"))
        .await?
        .json()
        .await?;
    let s = |v: &serde_json::Value| {
        v.as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("keys document is incomplete"))
    };
    let log_vkey = s(&keys["log_vkey"])?;
    let admin_key = s(&keys["admin"]["public_key"])?;
    let service_key = s(&keys["service"]["public_key"])?;
    let witnesses: Vec<String> = keys["witnesses"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|w| w["vkey"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let threshold = (keys["witness_threshold"].as_u64().unwrap_or(0) as usize).max(min_threshold);

    for (name, pinned, now) in [
        ("log key", &state.log_vkey, &log_vkey),
        ("admin key", &state.admin_key, &admin_key),
        ("service key", &state.service_key, &service_key),
    ] {
        if let Some(p) = pinned
            && p != now
        {
            bail!(
                "the server's {name} changed since the last audit; investigate before trusting it"
            );
        }
    }
    if !state.witnesses.is_empty() && state.witnesses != witnesses {
        warnings.push("the witness list changed since the last audit".into());
    }

    let log = NoteVerifier::from_vkey(&log_vkey).map_err(|e| anyhow!("log vkey: {e}"))?;
    let wv = witnesses
        .iter()
        .map(|w| CosignatureVerifier::from_vkey(w).map_err(|e| anyhow!("witness vkey: {e}")))
        .collect::<Result<Vec<_>>>()?;
    let note = get(http, &format!("{base}/log/v1/checkpoint"))
        .await?
        .text()
        .await?;
    let cp =
        verify_checkpoint(&note, &log, &wv, threshold).map_err(|e| anyhow!("checkpoint: {e}"))?;
    if threshold == 0 {
        warnings.push(
            "no witness co-signatures are required; a split view would not be detected".into(),
        );
    }

    if let Some(old_root) = &state.root {
        let old: [u8; 32] = B64
            .decode(old_root)?
            .try_into()
            .map_err(|_| anyhow!("stored root"))?;
        if cp.size < state.size {
            bail!("the log shrank from {} to {} entries", state.size, cp.size);
        }
        let proof: serde_json::Value = get(
            http,
            &format!(
                "{base}/log/v1/proof/consistency?first={}&second={}",
                state.size, cp.size
            ),
        )
        .await?
        .json()
        .await?;
        let proof: Vec<[u8; 32]> = proof["proof"]
            .as_array()
            .context("proof")?
            .iter()
            .map(|h| -> Result<[u8; 32]> {
                B64.decode(h.as_str().context("hash")?)?
                    .try_into()
                    .map_err(|_| anyhow!("hash length"))
            })
            .collect::<Result<_>>()?;
        if !verify_consistency(state.size, cp.size, &old, &cp.root, &proof) {
            bail!(
                "the log at size {} is not an extension of the size {} it showed before: history was rewritten",
                cp.size,
                state.size
            );
        }
    }

    // Rebuild the tree from raw entry bundles.
    let mut tree = MemoryTree::new();
    let mut leaves = Vec::with_capacity(cp.size as usize);
    let tiles = cp.size.div_ceil(TILE_WIDTH);
    for i in 0..tiles {
        let width = (cp.size - i * TILE_WIDTH).min(TILE_WIDTH) as u16;
        let path = TilePath::Entries { index: i, width }.render();
        let bytes = get(http, &format!("{base}/log/v1/tile/{path}"))
            .await?
            .bytes()
            .await?;
        let bundle = decode_bundle(&bytes).map_err(|e| anyhow!("entry tile {path}: {e:?}"))?;
        if bundle.len() != usize::from(width) {
            bail!(
                "entry tile {path} has {} entries, expected {width}",
                bundle.len()
            );
        }
        for leaf in bundle {
            tree.append(&leaf);
            leaves.push(leaf);
        }
    }
    if tree.root() != cp.root {
        bail!("the entries served do not hash to the checkpoint root");
    }

    let entries: Vec<SignedEntry> = leaves
        .iter()
        .enumerate()
        .map(|(i, l)| {
            serde_json::from_slice(l).with_context(|| format!("entry {i} is not a signed entry"))
        })
        .collect::<Result<_>>()?;
    let mut r = Replayer::new(&[key(&admin_key)?], &key(&service_key)?);
    let mut batches = 0;
    for e in &entries {
        if let EntryBody::BatchCreated { batch, .. } = &e.entry.body {
            let mut items = Vec::new();
            let mut after = 0i64;
            loop {
                let page: serde_json::Value = get(
                    http,
                    &format!("{base}/log/v1/batches/{batch}/items?after={after}&limit=50000"),
                )
                .await?
                .json()
                .await?;
                for it in page["items"].as_array().context("items")? {
                    items.push(ItemLeaf {
                        public_id: s(&it["public_id"])?,
                        commitment: s(&it["commitment"])?,
                    });
                }
                match page["next_after"].as_i64() {
                    Some(n) => after = n,
                    None => break,
                }
            }
            r.add_batch_items(BatchItems {
                batch: batch.clone(),
                items,
            });
            batches += 1;
        }
    }
    for e in &entries {
        r.push(e);
    }

    state.log_vkey = Some(log_vkey);
    state.admin_key = Some(admin_key);
    state.service_key = Some(service_key);
    state.witnesses = witnesses;
    state.size = cp.size;
    state.root = Some(B64.encode(cp.root));
    Ok(SyncReport {
        size: cp.size,
        cosignatures_required: threshold,
        batches,
        findings: r.findings().to_vec(),
        warnings,
    })
}
