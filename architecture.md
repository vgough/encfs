# EncFS - Architecture

An encrypted virtual filesystem that runs in userspace using FUSE, implemented in Rust for compatibility with legacy EncFS and memory safety.

<!--
Living Architecture Template v1.0
Source: https://github.com/ceaksan/living-architecture
Last verified: 2026-08-04
-->

For command reference, testing patterns, and coding conventions, see `AGENTS.md`. For the full crypto/format design rationale, see `docs/DESIGN.md`.

## Stack & Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `typed-fuse` | 0.11.0 (crates.io) | Typed libfuse3 bindings and path adapter |
| `clap` | 4.6.1 | CLI argument parsing |
| `anyhow` | 1.0.102 | Error handling |
| `serde` | 1.0.228 | Serialization/deserialization |
| `quick-xml` | 0.40.1 | XML parsing for V6 configs |
| `prost` + `prost-build`/`protoc-bin-vendored` | 0.14.4 | Protobuf codec for V7 configs; `build.rs` compiles `proto/encfs_config.proto` into `config_proto.rs` (vendored `protoc`, no system install needed) |
| `base64` | 0.22.1 | Base64 (URL-safe, no padding) encoding for filenames |
| `rust-i18n` | 4 | Internationalization |
| `tracing` & `tracing-subscriber` | 0.1 / 0.3 | Diagnostic events and log output |
| `rpassword` | 7.5.4 | Password prompts |
| `daemonix` | 0.1 | Background daemon support |
| `objc2-local-authentication` + `objc2`/`objc2-foundation`/`block2` | 0.3 / 0.6 | macOS only: Touch ID prompts for on-demand mounts (`touchid.rs`) |
| `libc` | 0.2.186 | POSIX syscalls; also backs `security.rs` process hardening |
| `chrono` | 0.4 | Date/time handling |
| `aes` / `blowfish` / `cbc` / `cfb-mode` | (various) | Legacy (V4-V6 compatible) block/stream ciphers, used by `crypto/ssl.rs` |
| `aes-gcm` | 0.10 | AEAD wrap of the volume key for V7 configs (`crypto/aead.rs`) |
| `aes-gcm-siv` | 0.11.1 | V7 per-block authenticated encryption, implemented inside `crypto/ssl.rs` (not a separate cipher module) |
| `argon2` | 0.5 | KDF for V7 configs (Argon2id) |
| `pbkdf2` / `hmac` / `sha1` / `sha2` | (various) | Legacy KDF (PBKDF2-HMAC-SHA1), name-IV derivation, and V7 config-hash AAD (SHA-256) |
| `zeroize` | 1 | Zeroes key material on drop |
| `getrandom` | 0.4 | CSPRNG for salts/nonces |
| `sysinfo` | 0.39.6 | Runtime info (e.g. `encfsctl speed` sizing) |
| `tempfile` | 3 | Staged writes in reverse mode |
| `opentelemetry` / `opentelemetry_sdk` / `opentelemetry-otlp` / `opentelemetry-appender-tracing` + `tracing-opentelemetry` | 0.33 / 0.34 | Optional (`telemetry` feature, off by default): OTLP/HTTP export of operation spans and log events for `encfs --otel-endpoint` (reqwest blocking client, rustls) |

### Infrastructure

| Layer | Technology | Detail |
|-------|-----------|--------|
| Runtime | FUSE (Filesystem in Userspace) | Requires libfuse3-dev (Linux), compatible fuse3 package (FreeBSD), or macFUSE (macOS) |
| Language | Rust | Edition 2024 |
| CI/CD | GitHub Actions / Cirrus CI | Ubuntu-latest / FreeBSD 15.0 testing with live mounts |

## Module Map

```
encfs/
├── src/
│   ├── main.rs               # encfs binary: forward FUSE mount
│   ├── encfsctl.rs           # Control utility binary (info/passwd/decode/encode/cat/ls/new/...)
│   ├── encfsctl/fsck.rs      # `encfsctl fsck` command line: prompts, report, mount check
│   ├── fsck.rs               # Offline tree check: classifies undecodable names, recovers sync conflict copies (ADR 0007)
│   ├── encfsr.rs             # Reverse-mode FUSE binary
│   ├── lib.rs                # Library entry point, i18n init, integration tests
│   ├── security.rs           # Process hardening (core dumps, ptrace, mlockall)
│   ├── telemetry.rs          # `telemetry` feature only: OTLP trace and log export for `encfs --otel-endpoint`
│   ├── config.rs             # Config parsing/validation (V4/V5/V6/V7), key derivation & unwrap
│   ├── config_binary.rs      # Binary config format parser (V4/V5)
│   ├── config_proto.rs       # `prost`-generated V7 protobuf bindings (build-time, see build.rs)
│   ├── constants.rs          # Global constants (defaults, buffer sizes)
│   ├── fs.rs                 # Forward-mode FUSE filesystem implementation
│   ├── diriv.rs              # Directory IV mode (V7): `.encfs.diriv` sidecars, IV derivation walk helpers, validated cache
│   ├── diriv/platform.rs     # Platform-specific sidecar sync
│   ├── recrypt.rs            # Re-encrypting copies of backing entries under a new path IV (rename, fsck)
│   ├── conflict.rs           # Sync conflict copy probing (bases, confidence, recovery names), shared by fsck and recrypt
│   ├── symlink_target.rs     # Symlink target encoding (C++-compatible path form for V4-V6, single name for V7)
│   ├── idle_lock.rs          # Inactivity lock gating data ops in on-demand mode (`encfs --touchid`)
│   ├── rpc.rs                # Control requests over xattrs on the mount root (`encfsctl rpc`, ADR 0004)
│   ├── touchid.rs            # macOS only: Touch ID `Authenticator` via LocalAuthentication
│   ├── reverse_fs.rs         # Reverse-mode FUSE implementation (staged, validated writes)
│   └── crypto/
│       ├── mod.rs            # Crypto module exports
│       ├── cipher.rs         # `Cipher` trait: object-safe facade over volume crypto
│       ├── ssl.rs            # Sole `Cipher` impl (RustCrypto) — both legacy CBC/CFB+MAC and V7 AES-GCM-SIV block modes
│       ├── block.rs          # `BlockMode`/`BlockLayout`: per-block overhead and mode selection from config
│       ├── aead.rs           # V7 volume-key wrap only (AES-256-GCM, config hash as AAD)
│       └── file.rs           # File-level codec: header IV, block boundaries, read/write dispatch to `Cipher`
├── tests/                    # Integration tests (`*_test.rs`), `common/` and `live/` shared helpers
│   ├── fixtures/              # Test data (encrypted files)
│   └── live_mount.rs           # Live FUSE mount tests (`#[ignore]`, needs ENCFS_LIVE_TESTS=1)
├── locales/                  # i18n translation files (YAML): main.yml, ctl.yml, help.yml, lib.yml
└── .github/workflows/        # CI configuration
```

## Data Flow

```
Forward mount (encfs):
  FUSE op → typed-fuse PathFilesystem adapter (fs.rs)
    → path encrypt/decrypt (IV chaining: chained_name_iv / external_iv_chaining,
      or per-directory sidecar IVs in directory IV mode via diriv.rs)
    → crypto/file.rs (header IV, block boundaries)
    → dyn Cipher (crypto/cipher.rs trait, crypto/ssl.rs impl — legacy CBC/CFB+MAC
      or V7 AES-GCM-SIV, mode picked via crypto/block.rs::BlockMode)
    → backing filesystem I/O

Reverse mount (encfsr, V7 configs only):
  FUSE op on plaintext source → reverse_fs.rs encrypts on the fly for reads;
    `--write` stages ciphertext + validates authenticated blocks before
    committing to the plaintext source on flush/close
```

## Route / API Structure

*Not Applicable: EncFS is a CLI application and FUSE filesystem, not a web API.*
See `AGENTS.md` for full flag reference. Summary:

```
encfs [opts] /path/to/encrypted /path/to/mountpoint       # forward mount
encfsctl <info|passwd|decode|encode|cat|ls|showcruft|autopasswd|export|new|speed> ...
encfsr [--write] /path/to/source/.encfs7 /path/to/source /path/to/mountpoint
```

## Data Model

| Component | Purpose |
|-------|---------|
| File Header | 0, 8, or 12 bytes — see below. Contains the per-file IV when present. |
| File Blocks | Encrypted chunks of file data |

Encrypted file layout: `[Header: 0/8/12 bytes] [Block 0] [Block 1] ... [Block N]`

Header size (`EncfsConfig::header_size()`) is conditional:
- `unique_iv = false` (headerless, including all reverse-mode configs): 0 bytes. The file IV is derived from the path instead (64-bit).
- `unique_iv = true`, narrow (default before this ADR, or `--legacy-file-iv` / any V4-V6 / pre-ADR V7 config): 8 bytes, a random 64-bit file IV.
- `unique_iv = true`, wide (`wide_file_iv = true`, the default for new V7/AES-GCM-SIV filesystems): 12 bytes, a random 96-bit file IV. Requires V7 + AES-GCM-SIV block mode; see ADR 0001.

Do not conflate the 64-bit *file seed* (the header/path-derived value above) with the 96-bit *AES-GCM-SIV nonce* every block uses: even the narrow 64-bit seed produces a full 96-bit nonce by mixing in the 64-bit block number, so AES-GCM-SIV always receives 96 nonce bits — widening the file IV increases how many of those bits are unpredictable per file, not the nonce length itself.

- **Legacy (V4-V6):** block = `[MAC: block_mac_bytes (0-8)] [Random: block_mac_rand_bytes] [Data]`. `block_mac_rand_bytes` must be 0 (not implemented). MAC is optional.
- **V7 (AES-GCM-SIV, default for new filesystems):** block = `[Ciphertext][16-byte tag]`; nonce/AAD derived from file IV + block number (narrow: 12-byte nonce / 16-byte AAD; wide: 12-byte nonce / 20-byte AAD — see ADR 0001 for the exact byte layout). Authentication is always on, no separate MAC/Random fields.

Directory IV mode (V7, the `encfsctl new` default, ADR 0002): every
ciphertext directory, including the root, holds `.encfs.diriv`, 16 random
plaintext bytes. Names inside the directory are encrypted under an IV derived
from it (`HMAC-SHA256(key, "encfs.diriv.v1\0" || diriv)`), so they depend only
on the parent directory and a directory rename is one rename(2). Requires
`minimum_reader_version >= 4`.

Full rationale and byte-level detail: `docs/DESIGN.md`.

## Configuration & Environment

| Variable | Purpose | Secret |
|----------|---------|--------|
| `ENCFS_LIVE_TESTS` | If set to 1, enables live FUSE mount tests during `cargo test`. | No |
| `RUST_LOG` | Controls tracing output levels on stderr (e.g., `debug`), and of the log events `--otel-endpoint` exports. Does not affect which spans it exports. | No |
| `OTEL_EXPORTER_OTLP_HEADERS` | With `--otel-endpoint`: extra HTTP headers (`key=value,...`) sent to the collector with both traces and logs, e.g. authorization. Keeps tokens off the command line. Use this one for headers both signals need. | Yes |
| `OTEL_EXPORTER_OTLP_TRACES_HEADERS` / `OTEL_EXPORTER_OTLP_LOGS_HEADERS` | With `--otel-endpoint`: headers for one signal only, used instead of `OTEL_EXPORTER_OTLP_HEADERS` for it. Setting only the traces one leaves log requests without it, so a collector that requires it rejects them, and those events are lost. | Yes |
| `OTEL_EXPORTER_OTLP_TIMEOUT` / `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT` / `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT` | With `--otel-endpoint`: export request timeout in milliseconds (default 10000), for both signals or one. | No |
| `OTEL_TRACES_SAMPLER` / `OTEL_TRACES_SAMPLER_ARG` | With `--otel-endpoint`: sampling (e.g. `traceidratio` and `0.1`); all operations are exported by default. | No |
| `OTEL_SERVICE_NAME` / `OTEL_RESOURCE_ATTRIBUTES` | With `--otel-endpoint`: resource attributes; the service name defaults to `encfs`. | No |
| `OTEL_BSP_*` | With `--otel-endpoint`: batch span processor queue size, batch size and delay. | No |
| `OTEL_BLRP_*` | With `--otel-endpoint`: batch log record processor queue size, batch size, delay and export timeout. | No |
| `LANG` | System locale, used to initialize translations via `rust-i18n`. | No |
| `NO_COLOR` | Disables ANSI color in `encfsctl` output when set (any value). | No |

## Security

- Memory safety enforced via Rust, mitigating C++-inherited buffer overflows.
- **Process hardening (`security.rs`):** `harden_process()` runs at startup in `encfs`/`encfsr` — disables core dumps (`RLIMIT_CORE=0`) and marks the process non-dumpable (`prctl`/`procctl`/`ptrace` per-platform). `lock_memory()` (`mlockall`) exists but is **not** called automatically — opt in explicitly if key material must be pinned out of swap.
- **Key derivation:** V7 uses Argon2id (64 MiB memory, 3 iterations, 4 threads by default); legacy formats use PBKDF2-HMAC-SHA1.
- **V7 config integrity:** the volume key is AES-256-GCM wrapped with the SHA-256 hash of the rest of the config as AAD (`crypto/aead.rs`, `config.rs`) — any tampering with cipher/KDF/feature-flag fields fails decryption.
- Backward-compatibility formats (V4/V5 binary) are **read-only**.
- Path IV usage in paranoia mode (`external_iv_chaining` enabled): file headers must be decrypted with the path IV, not 0.
- Filename encryption: Base64 (URL-safe, no padding) over a stream or block cipher; IV derived from HMAC of the plaintext name (plus parent IV under `chained_name_iv`).
- Config validation (`EncfsConfig::validate`, `config.rs`): `plain_data` must be false, `block_mac_rand_bytes` must be 0, `key_size` positive and a multiple of 8, `block_mac_bytes` in `0..=8` for legacy or exactly 16 for V7 AES-GCM-SIV, block size must exceed the block's crypto overhead.

## Constraints & Trade-offs

| Decision | Reason | Trade-off |
|----------|--------|-----------|
| 64-bit IVs and MACs (legacy V4-V6) | Read/write compatibility with legacy C++ EncFS formats | Cryptographically weaker than modern standards; superseded by V7 for new filesystems |
| Single key for encryption/auth (legacy) | Backward compatibility | Cryptographic weakness (key reuse); V7 uses AEAD instead |
| Stream cipher for last file block (legacy) | Backward compatibility | May leak information, lacking full authenticated encryption |
| V4/V5 configurations as Read-Only | Reduce complexity while allowing data recovery | Cannot create new filesystems using these legacy formats |

## Known Tech Debt

- **Concurrency/correctness:** tracked live in `TODO.md` (per-file `RwLock`, `flock`, `fsync` are fixed; directory rename under IV chaining is still a non-atomic copy+delete race, and hard links can break per-file IV when `header_size == 0`).
- **Legacy protocol weaknesses (High):** weak IVs, 64-bit MACs, unauthenticated file holes — inherent to the V4-V6 wire format and unfixable without breaking backward compatibility. V7 (AES-GCM-SIV) does not have these limitations; see Security above.
- **Incomplete Features (Medium):** `block_mac_rand_bytes` is not yet supported and must be 0.
- **Performance (Low):** Performance over NFS is known to be poor due to upstream FUSE limitations.

## Code Hotspots

| File | Changes | Risk |
|------|---------|------|
| `src/fs.rs` | Forward-mode FUSE adapter, handles all filesystem operations | High (core logic, error mapping, concurrency — see `TODO.md`) |
| `src/crypto/ssl.rs` | Sole `Cipher` impl: legacy CBC/CFB+MAC and V7 AES-GCM-SIV block crypto | High (cryptographic correctness for every read/write) |
| `src/crypto/file.rs` | Block-boundary logic, header reading, dispatch to `Cipher` | High (cryptographic data integrity) |
| `src/reverse_fs.rs` | Reverse-mode staged/validated writes back to plaintext source | High (transactional correctness, newer code path) |
| `src/config.rs` | Config schema evolution, multi-format parsing (V4/V5/V6/V7), key derivation/unwrap | Medium |

---

## Optional Modules

### i18n

- **Locales:** `main.yml` (binary), `ctl.yml` (utility), `help.yml` (CLI help text), `lib.yml` (library-level strings).
- **Macro:** `t!("key.subkey", param = value)`
- **Initialization:** Reads `LANG` environment variable.
- **Note:** Help text functions return `String` for late evaluation after locale initialization.

### Telemetry (`telemetry` feature)

- **Build:** `cargo build --features telemetry`; off by default, since it adds an HTTP client and TLS stack.
- **Use:** `encfs --otel-endpoint http://collector:4318 <root> <mount>`. The URL is the collector's base URL; traces go to `/v1/traces` and logs to `/v1/logs` under it (a URL already ending in either names the same base). `http` and `https` (rustls with the platform's trust store) are accepted.
- **What is exported:**
  - Traces: the DEBUG span each `EncFs` operation runs in (name, backing `path`/`new_path`, `req`, sizes, offsets, flags, modes, pid, timing) and the events inside it.
  - Logs: the events that would otherwise go to stderr, from `encfs` and `typed_fuse` only, at the stderr level (INFO; DEBUG with `-v`/`-d`; or `RUST_LOG`). An event inside an operation's span carries that span's trace and span IDs; the span also keeps it as a span event, at any log level.
  - Plaintext names, symlink targets, xattr names and file data never appear in either. Backing names, sizes and access timing do leave the host, and so do log messages outside operations, such as idle-lock transitions. Messages logged before export starts (the root and mount point paths among them) go only to stderr.
- **Destination vs. level:** while export runs, exported events below WARN no longer go to stderr. Warnings and errors still do as well in the foreground (`-f`/`-d`; a daemon's stderr goes nowhere), so they aren't lost when the collector can't be reached or refuses logs, and so do the events of crates that aren't exported (such as the exporter's own), at the level `RUST_LOG` or `-v`/`-d` set, e.g. `RUST_LOG=opentelemetry_otlp=debug` to find out why export fails. `-v`/`-d` change only the level, and `-d` still keeps `encfs` in the foreground, which is how to debug export. The macOS unified log is unaffected, and keeps warnings and errors in daemon mode too.
- **Lifecycle:** export starts after daemonizing (threads don't survive `fork`), and events go to stderr until then, so startup errors still reach the terminal. When the mount ends, the final batches are sent and stderr takes over again.

<!-- Other modules from the template have been omitted as they are not relevant to this project. -->
