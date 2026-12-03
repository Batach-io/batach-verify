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
    /// How many witness co-signatures the server required at the last run.
    #[serde(default)]
    pub witness_threshold: usize,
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

/// Run one audit. The keys and the witness set seen on an earlier run are
/// kept, and the audit refuses to continue if the server later presents
/// different ones. `accept_witness_change` takes a changed witness set, or a
/// lower number of required co-signatures, on purpose.
pub async fn sync(
    http: &reqwest::Client,
    base: &str,
    state: &mut SyncState,
    min_threshold: usize,
    accept_witness_change: bool,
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
    let served_threshold = keys["witness_threshold"].as_u64().unwrap_or(0) as usize;
    let threshold = served_threshold.max(min_threshold);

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
    // A saved witness set is kept like the keys. A log that replaces its
    // witnesses, adds some, or requires fewer co-signatures could otherwise
    // meet the requirement with keys of its own. The first witnesses of a
    // log that had none replace nothing.
    if !state.witnesses.is_empty() {
        let sorted = |list: &[String]| {
            let mut list = list.to_vec();
            list.sort();
            list
        };
        let change = if sorted(&state.witnesses) != sorted(&witnesses) {
            Some("the server's witness list changed since the last audit".to_string())
        } else if served_threshold < state.witness_threshold {
            Some(format!(
                "the server now requires {served_threshold} witness co-signatures, down from {} at the last audit",
                state.witness_threshold
            ))
        } else {
            None
        };
        if let Some(change) = change {
            if !accept_witness_change {
                bail!(
                    "{change}; investigate, then run again with --accept-witness-change to accept it"
                );
            }
            warnings.push(format!("{change}; accepted"));
        }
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
    state.witness_threshold = served_threshold;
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

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    use batach_log::note::{Checkpoint, Cosigner, Note, NoteSigner};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    use super::*;

    /// What the test log answers with; a test swaps the keys between runs.
    struct Served {
        keys: String,
        checkpoint: String,
    }

    /// A log of no entries over HTTP: its keys, its checkpoint and the
    /// (empty) proof that it still extends itself.
    fn serve(served: Arc<Mutex<Served>>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 4096];
                let mut n = 0;
                while n < buf.len() && !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf[n..]) {
                        Ok(k) if k > 0 => n += k,
                        _ => break,
                    }
                }
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("");
                let body = {
                    let served = served.lock().expect("served");
                    match path {
                        "/log/v1/keys" => Some(served.keys.clone()),
                        "/log/v1/checkpoint" => Some(served.checkpoint.clone()),
                        p if p.starts_with("/log/v1/proof/consistency") => {
                            Some(r#"{"proof":[]}"#.to_string())
                        }
                        _ => None,
                    }
                };
                let response = match body {
                    Some(b) => format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}",
                        b.len()
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string()
                    }
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    fn public_key() -> String {
        B64.encode(SigningKey::generate(&mut OsRng).verifying_key().to_bytes())
    }

    fn witness(name: &str) -> Cosigner {
        Cosigner::new(name, SigningKey::generate(&mut OsRng)).expect("witness")
    }

    /// A test log with its admin and service keys fixed for its lifetime.
    struct TestLog {
        signer: NoteSigner,
        admin: String,
        service: String,
        served: Arc<Mutex<Served>>,
        url: String,
    }

    impl TestLog {
        /// An empty log whose checkpoint every one of `cosigners` co-signed.
        fn new(cosigners: &[&Cosigner]) -> Self {
            let signer =
                NoteSigner::new("log.test/v1", SigningKey::generate(&mut OsRng)).expect("log key");
            let checkpoint = Checkpoint {
                origin: "log.test/v1".into(),
                size: 0,
                root: MemoryTree::new().root(),
            };
            let mut note = Note::new(checkpoint.body()).expect("note");
            signer.sign(&mut note);
            for (i, c) in cosigners.iter().enumerate() {
                c.cosign(&mut note, 1_700_000_000 + i as u64);
            }
            let served = Arc::new(Mutex::new(Served {
                keys: String::new(),
                checkpoint: note.render(),
            }));
            let url = serve(served.clone());
            Self {
                signer,
                admin: public_key(),
                service: public_key(),
                served,
                url,
            }
        }

        /// List these witnesses, and require this many co-signatures.
        fn list(&self, witnesses: &[&Cosigner], threshold: usize) {
            let witnesses: Vec<_> = witnesses
                .iter()
                .map(|w| serde_json::json!({ "vkey": w.verifier().vkey() }))
                .collect();
            self.served.lock().expect("served").keys = serde_json::json!({
                "log_vkey": self.signer.verifier().vkey(),
                "admin": { "public_key": self.admin },
                "service": { "public_key": self.service },
                "witnesses": witnesses,
                "witness_threshold": threshold,
            })
            .to_string();
        }

        async fn audit(&self, state: &mut SyncState, accept: bool) -> Result<SyncReport> {
            sync(&reqwest::Client::new(), &self.url, state, 0, accept).await
        }
    }

    fn vkeys(witnesses: &[&Cosigner]) -> Vec<String> {
        witnesses.iter().map(|w| w.verifier().vkey()).collect()
    }

    #[tokio::test]
    async fn replaced_witnesses_fail_the_audit_until_they_are_accepted() {
        let (a, b, c, d) = (witness("a"), witness("b"), witness("c"), witness("d"));
        // The checkpoint carries valid co-signatures from all four.
        let log = TestLog::new(&[&a, &b, &c, &d]);
        let mut state = SyncState::default();

        log.list(&[&a, &b], 2);
        let first = log.audit(&mut state, false).await.expect("first audit");
        assert_eq!(first.cosignatures_required, 2);
        assert_eq!(state.witnesses, vkeys(&[&a, &b]));

        // The log now lists two other witnesses, whose co-signatures are valid.
        log.list(&[&c, &d], 2);
        let err = match log.audit(&mut state, false).await {
            Ok(_) => panic!("replaced witnesses were accepted"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("witness list changed"), "{err}");
        assert_eq!(state.witnesses, vkeys(&[&a, &b]), "the saved list is kept");

        // The person running the audit accepts the new list on purpose.
        let accepted = log.audit(&mut state, true).await.expect("accepted audit");
        assert!(accepted.findings.is_empty());
        assert_eq!(state.witnesses, vkeys(&[&c, &d]));
        log.audit(&mut state, false).await.expect("later audit");
    }

    #[tokio::test]
    async fn an_added_witness_fails_the_audit() {
        let (a, b, c) = (witness("a"), witness("b"), witness("c"));
        let log = TestLog::new(&[&a, &b, &c]);
        let mut state = SyncState::default();
        log.list(&[&a, &b], 2);
        log.audit(&mut state, false).await.expect("first audit");

        log.list(&[&a, &b, &c], 2);
        assert!(log.audit(&mut state, false).await.is_err());
        assert_eq!(state.witnesses, vkeys(&[&a, &b]));
    }

    #[tokio::test]
    async fn fewer_required_co_signatures_fail_the_audit() {
        let (a, b) = (witness("a"), witness("b"));
        let log = TestLog::new(&[&a, &b]);
        let mut state = SyncState::default();
        log.list(&[&a, &b], 2);
        log.audit(&mut state, false).await.expect("first audit");

        log.list(&[&a, &b], 1);
        let err = match log.audit(&mut state, false).await {
            Ok(_) => panic!("a lower requirement was accepted"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("co-signatures"), "{err}");

        let accepted = log.audit(&mut state, true).await.expect("accepted audit");
        assert_eq!(accepted.cosignatures_required, 1);
    }

    #[tokio::test]
    async fn first_witnesses_and_a_reordered_list_pass() {
        let (a, b) = (witness("a"), witness("b"));
        let log = TestLog::new(&[&a, &b]);
        let mut state = SyncState::default();

        // A log with no witnesses yet, as the first audit saw it.
        log.list(&[], 0);
        log.audit(&mut state, false)
            .await
            .expect("audit without witnesses");
        assert!(state.witnesses.is_empty());

        // Its first witnesses arrive: nothing saved is replaced.
        log.list(&[&a, &b], 2);
        log.audit(&mut state, false).await.expect("first witnesses");

        // The same witnesses in another order are the same list.
        log.list(&[&b, &a], 2);
        log.audit(&mut state, false).await.expect("reordered list");
    }
}
