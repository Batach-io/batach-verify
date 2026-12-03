//! `batach-verify`: check Batach's public log without trusting Batach.
//!
//! ```text
//! batach-verify checkpoint --note checkpoint.txt --log-vkey <vkey> \
//!     --witness name=<base64 key> --witness name=<base64 key> --threshold 2
//! batach-verify replay --entries entries.jsonl --batch B1=items-B1.jsonl \
//!     --admin-key <base64> --service-key <base64>
//! batach-verify sync --url https://batach.io --state batach-audit.json
//! ```
//!
//! `sync` is the one to schedule: it audits the live log end to end and
//! remembers what it saw, so a rewritten history is caught on the next run.

use std::fs;

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use batach_core::entry::{ItemLeaf, SignedEntry};
use batach_log::note::{CosignatureVerifier, NoteVerifier, verify_checkpoint};
use batach_verifier::{BatchItems, Replayer};
use clap::{Parser, Subcommand};
use ed25519_dalek::VerifyingKey;

#[derive(Parser)]
#[command(
    name = "batach-verify",
    version,
    about = "Independently verify the Batach transparency log"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify a checkpoint's log signature and witness co-signatures.
    Checkpoint {
        #[arg(long)]
        note: String,
        #[arg(long)]
        log_vkey: String,
        /// Witness as name=base64-public-key. Repeat for each witness.
        #[arg(long)]
        witness: Vec<String>,
        #[arg(long, default_value_t = 2)]
        threshold: usize,
    },
    /// Replay log entries (one JSON entry per line) and report problems.
    Replay {
        #[arg(long)]
        entries: String,
        /// Batch item list as BATCH=path. Repeat for each batch.
        #[arg(long)]
        batch: Vec<String>,
        #[arg(long)]
        admin_key: Vec<String>,
        #[arg(long)]
        service_key: String,
    },
    /// Audit a live log: checkpoint, witnesses, consistency with the last
    /// run, the tree rebuilt from raw entries, and a full replay.
    Sync {
        #[arg(long, default_value = "https://batach.io")]
        url: String,
        /// Where to remember keys and the last checkpoint between runs.
        #[arg(long, default_value = "batach-audit.json")]
        state: String,
        /// Require at least this many witness co-signatures, whatever the
        /// server says.
        #[arg(long, default_value_t = 0)]
        min_witnesses: usize,
        /// Accept a witness list, or a number of required co-signatures,
        /// that changed since the last run.
        #[arg(long)]
        accept_witness_change: bool,
    },
}

fn key(b64: &str) -> Result<VerifyingKey> {
    let raw: [u8; 32] = B64
        .decode(b64)?
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&raw)?)
}

fn jsonl<T: serde::de::DeserializeOwned>(path: &str) -> Result<Vec<T>> {
    fs::read_to_string(path)
        .with_context(|| format!("reading {path}"))?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, l)| serde_json::from_str(l).with_context(|| format!("{path} line {}", i + 1)))
        .collect()
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Sync {
            url,
            state,
            min_witnesses,
            accept_witness_change,
        } => {
            let path = std::path::PathBuf::from(&state);
            let mut st = batach_verifier::sync::SyncState::load(&path)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let http = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()?;
            let report = rt.block_on(batach_verifier::sync::sync(
                &http,
                &url,
                &mut st,
                min_witnesses,
                accept_witness_change,
            ))?;
            for w in &report.warnings {
                println!("warning: {w}");
            }
            if !report.findings.is_empty() {
                for f in &report.findings {
                    println!("entry {}: {}", f.index, f.message);
                }
                bail!("{} problem(s) found", report.findings.len());
            }
            st.save(&path)?;
            println!(
                "OK  {} entries, {} batches, checkpoint co-signed by at least {} witness(es), no problems found",
                report.size, report.batches, report.cosignatures_required
            );
        }
        Cmd::Checkpoint {
            note,
            log_vkey,
            witness,
            threshold,
        } => {
            let text = fs::read_to_string(&note).with_context(|| format!("reading {note}"))?;
            let log = NoteVerifier::from_vkey(&log_vkey).map_err(|e| anyhow!("{e}"))?;
            let witnesses = witness
                .iter()
                .map(|w| {
                    let (name, k) = w
                        .split_once('=')
                        .ok_or_else(|| anyhow!("witness must be name=key"))?;
                    CosignatureVerifier::new(name, key(k)?).map_err(|e| anyhow!("{e}"))
                })
                .collect::<Result<Vec<_>>>()?;
            let cp = verify_checkpoint(&text, &log, &witnesses, threshold)
                .map_err(|e| anyhow!("{e}"))?;
            println!(
                "OK  {}  size {}  root {}",
                cp.origin,
                cp.size,
                B64.encode(cp.root)
            );
        }
        Cmd::Replay {
            entries,
            batch,
            admin_key,
            service_key,
        } => {
            let admins = admin_key
                .iter()
                .map(|k| key(k))
                .collect::<Result<Vec<_>>>()?;
            let mut r = Replayer::new(&admins, &key(&service_key)?);
            for b in &batch {
                let (id, path) = b
                    .split_once('=')
                    .ok_or_else(|| anyhow!("batch must be BATCH=path"))?;
                let items: Vec<ItemLeaf> = jsonl(path)?;
                r.add_batch_items(BatchItems {
                    batch: id.to_string(),
                    items,
                });
            }
            let log: Vec<SignedEntry> = jsonl(&entries)?;
            for e in &log {
                r.push(e);
            }
            if r.findings().is_empty() {
                println!("OK  {} entries replayed, no problems found", log.len());
            } else {
                for f in r.findings() {
                    println!("entry {}: {}", f.index, f.message);
                }
                bail!("{} problem(s) found", r.findings().len());
            }
        }
    }
    Ok(())
}
