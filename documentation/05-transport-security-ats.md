# 05 — Transport Security & Post-Quantum Cryptography (ATS)

| Field | Value |
|---|---|
| **Crates** | [`aeron-ats`](../crates/aeron-ats/), [`aeron-common`](../crates/aeron-common/) (`ats.rs`), [`aeron-driver`](../crates/aeron-driver/) (`interceptor.rs`) |
| **Binaries** | `aeron-ats-keygen` |
| **Cargo features** | `aeron-driver` `default = ["ats"]` (`--no-default-features` disables) |
| **Extension spec(s)** | [06 — Transport Security (ATS)](../docs/extensions/06-transport-security-ats.md) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

- **Use ATS when:** you need confidentiality, integrity, and mutual identity authentication over untrusted UDP or MDC networks—including post-quantum resistance (`Hybrid` or strict `Cnsa2` aligned with NSA CNSA 2.0 / CSA PP-26-4956).
- **Do not use ATS on:** `aeron:ipc` channels or `aeron-spy:` subscriptions (explicitly rejected by `DriverConductor`). You also cannot mix `ats=true` and `ats=false` on publications/subscriptions sharing the same underlying UDP endpoint.

---

## Security Modes & Cryptographic Primitives

Every ATS session encrypts payloads with **`AES-256-GCM`** (`CIPHER_SUITE_AES_256_GCM_SHA384 = 0x1302`, 32-byte key, 12-byte IV, 16-byte tag, max `2^32` records per key) and derives keys via **`HKDF-SHA384`** (`ATS_HKDF_SALT = b"aeron-ats-hkdf-salt-v1"`, labels `aeron-ats-session-key-v1`, `aeron-ats-wrap-key-v1`, `aeron-ats-sm-auth-key-v1`).

[`AtsSecurityMode`](../crates/aeron-common/src/ats.rs) controls key agreement and identity signature algorithms:

| Mode | `ats.mode` Values | Unicast / Shared `KeyAgreementType` | Key Exchange | Allowed Identity Key |
|---|---|---|---|---|
| **`Hybrid`** *(default)* | `hybrid`, `secp384r1mlkem1024` | `HybridSecP384r1MlKem1024 (0x0002)` / `HybridShared (0x0102)` | P-384 ECDH + ML-KEM-1024 (`ikm = ss_pq \|\| ss_ec`) | `ML-DSA-87` or `RSA` |
| **`Cnsa2`** | `cnsa2`, `cnsa-2.0`, `pqc`, `ml-kem-1024` | `MlKem1024 (0x0003)` / `MlKem1024Shared (0x0103)` | Pure ML-KEM-1024 | `ML-DSA-87` **only** (RSA rejected) |
| **`Classical`** | `classical`, `ecdhe`, `rsa` | `Ecdhe (0x0001)` / `Shared (0x0100)` | Pure P-384 ECDH | `RSA` **only** (ML-DSA-87 rejected) |

---

## Handshake, Wire Frames & Replay Protection

```mermaid
sequenceDiagram
    participant Pub as "Sender Driver (ATS Outgoing)"
    participant Sub as "Receiver Driver (ATS Incoming)"
    Pub->>Sub: "HDR_TYPE_ATS_SETUP (0x09) + AtsHeaderSet (0x0001..0x0015, sig over aeron-ats-auth-v2)"
    Sub->>Pub: "HDR_TYPE_ATS_SM (0x0A) + AtsHeaderSet (receiver ephemeral/CT + sig, or compact 28B sm_tag)"
    Note over Pub,Sub: "Both derive AES-256-GCM keys via HKDF-SHA384"
    Pub->>Sub: "HDR_TYPE_ATS_DATA (0x08) [32B AAD hdr | 12B nonce | 16B tag | ciphertext]"
    Note over Sub: "AEAD verify BEFORE 256-bit RFC 6479 ReplayWindow check"
    Sub->>Pub: "HDR_TYPE_ATS_SM (0x0A) [36B SM + compact 28B sm_tag over aeron-ats-sm-v1 AAD]"
    Sub->>Pub: "HDR_TYPE_NAK (0x02) + 60B trailer [32B peer_fp + 28B sm_tag over aeron-ats-nak-v1 AAD]"
```

Key protocol rules implemented in [`crates/aeron-ats/src/`](../crates/aeron-ats/src/lib.rs) and [`crates/aeron-common/src/ats.rs`](../crates/aeron-common/src/ats.rs):

- **AAD & Nonce Discipline:** `encode_ats_data_header` writes `HDR_TYPE_ATS_DATA (0x08)` with `term_offset = 0`, `term_id = initial_term_id`, and `reserved_value = 0` as the 32-byte AAD, followed by `12B nonce (salt[4] || ctr[8])`, `16B tag`, and encrypted payload.
- **Anti-Replay:** Receiver validates a 256-bit RFC 6479 `ReplayWindow` **strictly after** AEAD tag verification succeeds, preventing unauthenticated packets from shifting the window.
- **Option Header Enforcement (`AtsHeaderSet`):** Enforces ignore flag `I = 0` on all ATS options (`0x0001..=0x02FF`), rejects duplicate ATS options or unknown `I = 0` options, and skips unknown `I = 1` options.
- **Plaintext Drop:** Any unauthenticated/unencrypted `DATA`, `SETUP`, `SM`, `NAK`, `RTTM`, or `ERR` frame arriving on an ATS-protected channel is dropped and counted in `ATS_DISCARDS_NON_ATS_TYPE_ID (66)`.
- **Concurrency & DoS Bounds:** `AtsChannelInterceptor` is `Send + Sync`. Heavy PQC/EC/RSA operations run outside session-map locks; unestablished receiver sessions are capped at `1024` (with `10s` TTL) and pending elicitations at `256` (throttled by `ELICITATION_COOLDOWN_NS`).

---

## Key Generation & Configuration Workflow

### 1. Generate Driver Keys & `ats.conf` with `aeron-ats-keygen`

```bash
cargo run --release -p aeron-ats --bin aeron-ats-keygen -- \
  --algorithm ml-dsa-87 \
  --mode hybrid \
  --out-dir /etc/aeron/ats \
  --name driver-a
```

| Flag | Values | Default | Output |
|---|---|---|---|
| `--algorithm` | `ml-dsa-87`, `rsa-4096`, `rsa-2048` | `ml-dsa-87` | Writes `<name>-private-key.pem` (`0600` on Unix) & `<name>-public-key.pem` |
| `--mode` | `hybrid`, `cnsa2`, `classical` | `hybrid` | Written into `<name>-ats.conf` as `ats.mode` |
| `--out-dir` | Directory path | `.` | Target directory |
| `--name` | Prefix | `driver` | Filename prefix |

Combine all trusted peer `<peer>-public-key.pem` files into a single PEM bundle referenced by `public.key.file` in each driver's `ats.conf`:

```properties
# /etc/aeron/ats/ats.conf
ats.mode=hybrid
include.pq.identity.key=false
private.key.file=driver-a-private-key.pem
public.key.file=trusted-peers.pem
```

### 2. Enable ATS on the Media Driver

**Via environment variables (`aeronmd` or embedded `Context::new()`):**

```bash
export AERON_TRANSPORT_SECURITY_CONF_DIR=/etc/aeron/ats
export AERON_TRANSPORT_SECURITY_CONF_FILE=ats.conf
export AERON_UDP_CHANNEL_OUTGOING_INTERCEPTORS=aeron_transport_security_channel_interceptor_load
export AERON_UDP_CHANNEL_INCOMING_INTERCEPTORS=aeron_transport_security_channel_interceptor_load
cargo run --release -p aeron-driver --bin aeronmd
```

**Programmatically in Rust:**

```rust
use std::path::Path;
use aeron_ats::AtsConfig;
use aeron_common::ats::ATS_INTERCEPTOR_SYMBOL_NAME;
use aeron_driver::{Context, MediaDriver};

let ats_cfg = AtsConfig::from_file(Path::new("/etc/aeron/ats/ats.conf"), Some(Path::new("/etc/aeron/ats")))?;
let ctx = Context::new()
    .set_ats_config(ats_cfg)
    .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
    .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME);

let _driver = MediaDriver::launch(ctx)?;
```

### 3. Enforce ATS on Channel URIs (`?ats=true`)

- Add `|ats=true` (or `|ats=false`) to UDP channel URIs:
  - `aeron:udp?endpoint=10.0.0.2:40123|ats=true`
- **Driver rules (`DriverConductor`):**
  - `ats=true` requires an ATS interceptor to be loaded (`InterceptorChains::has_ats == true`); otherwise registration fails.
  - `ats=true` is rejected on `aeron:ipc` and `aeron-spy:` channels.
  - Publications/subscriptions sharing an endpoint cannot mix `ats=true` and `ats=false`.
  - On kernel-bypass providers, `ats=true` clamps effective MTU by `64` bytes to leave room for the ATS nonce + AEAD tag.

---

## Public Rust API (`aeron-ats`)

`crates/aeron-ats/src/lib.rs` exports:
- `AtsConfig` (`from_keys`, `with_include_pq_identity_key`, `from_env`, `from_file`)
- `AtsChannelInterceptor`, `AtsCounters`
- Key management: `IdentityPrivateKey`, `IdentityPublicKey`, `parse_private_key_pem`, `parse_public_keys_pem`, `sha256_fingerprint`
- Session state: `EndpointSessionKey`, `SenderSessionState`, `ReceiverSessionState`, `ELICITATION_COOLDOWN_NS`

---

## ATS Counters (`65..=74`) & Troubleshooting

| Type ID | Constant | Meaning & Troubleshooting |
|---|---|---|
| `65` | `ATS_TRANSPORTS_TYPE_ID` | Active ATS-protected transport endpoints. |
| `66` | `ATS_DISCARDS_NON_ATS_TYPE_ID` | Plaintext/non-ATS frames dropped on an ATS endpoint (check mismatched `ats=true`/`false` peer). |
| `67` | `ATS_BYTES_ENCRYPTED_TYPE_ID` | Total payload bytes encrypted. |
| `68` | `ATS_BYTES_DECRYPTED_TYPE_ID` | Total payload bytes decrypted. |
| `69` | `ATS_AEAD_ERRORS_TYPE_ID` | AEAD tag verification or replay-window rejections (tampering, duplicate injection, or key mismatch). |
| `70` | `ATS_RSA_KEY_UNKNOWN_TYPE_ID` | Peer identity key not found in `trusted_peers` (`public.key.file`). |
| `71` | `ATS_EC_KEY_SIG_ERRORS_TYPE_ID` | Identity signature or transcript verification failure during `ATS_SETUP` / `ATS_SM`. |
| `72` | `ATS_UNICAST_RE_KEYINGS_TYPE_ID` | Completed session re-keying events. |
| `73` | `ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID` | Peer attempted re-key with a different identity key fingerprint than established session. |
| `74` | `ATS_DROPPED_SM_TYPE_ID` | Invalid or unauthenticated `ATS_SM` / `NAK` frames dropped. |

*(Legacy pre-1.49.2 read paths used `ATS_LEGACY_TYPE_ID_MIN = 70`..`ATS_LEGACY_TYPE_ID_MAX = 79`.)*

---

## Gotchas, Invariants & Known Limitations

- **Default feature:** `ats` is in `aeron-driver`'s `default` feature list. Compile with `--no-default-features` if you want to omit `aeron-ats` and its crypto dependencies.
- **Mode vs key validation:** `AtsConfig` strictly rejects RSA keys in `Cnsa2` mode and rejects `ML-DSA-87` keys in `Classical` mode.
- **Peer trust bundle:** `public.key.file` is optional in `ats.conf` syntax, but peer handshakes will fail with `ATS_RSA_KEY_UNKNOWN_TYPE_ID (70)` unless trusted peer public keys are provided.
