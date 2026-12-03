# batach-verify

Verify Batach's public log on your own computer.

Batach records every company, product, batch, recall and registration in a public log at [batach.io/log](https://batach.io/log). `batach-verify` downloads the whole log and verifies it on your computer. It does not rely on Batach's website or apps for the result.

## What one run verifies

1. The newest checkpoint carries the log's signature. A checkpoint is the log's signed statement of how many records it holds.
2. The log still holds every record it held on your last run. A record that was changed or removed fails this step.
3. The log rebuilt from the raw records matches the checkpoint.
4. Every record follows Batach's rules. Each record must be signed by a key that is allowed to sign it, and each item moves only through the states the rules allow.

## Download

Each [release](https://github.com/Batach-io/batach-verify/releases/latest) has one file for each kind of computer.

| Computer | File |
| --- | --- |
| Mac with Apple silicon | `batach-verify-macos-arm64.tar.gz` |
| Mac with an Intel processor | `batach-verify-macos-x86_64.tar.gz` |
| Linux, x86-64 | `batach-verify-linux-x86_64.tar.gz` |
| Linux, ARM64 | `batach-verify-linux-arm64.tar.gz` |
| Windows, x86-64 | `batach-verify-windows-x86_64.zip` |

On macOS and Linux, download and unpack the file in a terminal. This example is for a Mac with Apple silicon:

```bash
curl -LO https://github.com/Batach-io/batach-verify/releases/latest/download/batach-verify-macos-arm64.tar.gz
tar -xzf batach-verify-macos-arm64.tar.gz
./batach-verify --version
```

On Windows, download the `.zip` file and unpack it. Open PowerShell in the unpacked folder and run `.\batach-verify.exe --version`. Where this page says `./batach-verify`, type `.\batach-verify.exe`.

`SHA256SUMS` in each release lists the SHA-256 sum of every file.

### Build it from the code

With a current stable [Rust](https://www.rust-lang.org/tools/install):

```bash
cargo install --locked --git https://github.com/Batach-io/batach-verify batach-verifier
```

Cargo puts the program on your path. Run it as `batach-verify`, without `./`.

## Verify the log

```bash
./batach-verify sync
```

A run that finds no problem ends with a line like this and exit code 0:

```text
OK  94 entries, 8 batches, checkpoint co-signed by at least 0 witness(es), no problems found
```

A run that finds a problem prints each one and ends with a non-zero exit code.

The first run saves the log's keys and the checkpoint it saw in `batach-audit.json`, in the folder you ran it from. Compare `log_vkey` in that file with the log key shown on [batach.io/log](https://batach.io/log). Keep the file. Every later run stops with an error if the server presents different keys, and proves that the log still holds every record from the run before. Once the file holds witnesses, a run also stops if the witness list changes or the log requires fewer co-signatures. The first witnesses of a log that had none are saved without an error.

To keep watch over the log, run the command on a schedule, once a day for example, and raise an alert on a non-zero exit code.

### Options

| Option | Meaning |
| --- | --- |
| `--url <address>` | The log to verify. The default is `https://batach.io`. |
| `--state <file>` | Where to keep the keys and the last checkpoint. The default is `batach-audit.json`. |
| `--min-witnesses <number>` | Fail unless at least this many witnesses co-signed the checkpoint. |
| `--accept-witness-change` | Accept a witness list, or a number of required co-signatures, that changed since your last run. Use it after you have found out why it changed. |

A witness is an independent party that co-signs a checkpoint after it has verified that the log only grew. When a run requires no witness co-signature, it prints this warning:

```text
warning: no witness co-signatures are required; a split view would not be detected
```

A split view is a log that shows different records to different people. This tool detects one only when witnesses co-sign the checkpoint.

### Files you already have

`batach-verify checkpoint` verifies the signatures on a checkpoint saved in a file. `batach-verify replay` replays records saved in a file, one JSON record on each line. Run either with `--help` for its options.

## What is in this repository

| Folder | Contents |
| --- | --- |
| `crates/batach-verifier` | The verifier and the `batach-verify` command. |
| `crates/batach-core` | The record format and the rules each record must follow. |
| `crates/batach-log` | The Merkle tree, proofs, checkpoints and witness co-signatures. |

## Questions and problems

Email [reach@batach.io](mailto:reach@batach.io).

## Licence

Apache License, Version 2.0. See [LICENSE](LICENSE).
