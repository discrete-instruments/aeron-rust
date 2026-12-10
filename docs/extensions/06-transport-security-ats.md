# Transport Security (ATS)

**Minimum protocol version:** frames `HDR_TYPE_ATS_DATA = 0x08`, `HDR_TYPE_ATS_SETUP = 0x09`,
`HDR_TYPE_ATS_SM = 0x0A`; counters `65..=74`.

ATS secures Aeron frames end to end. It is a **channel interceptor**: it sits between the
driver's transport and the wire, rewriting outgoing frames and validating incoming ones.
Client APIs are unchanged — the whole feature is below the client boundary.

## 1. Deployment shape

Two interceptor entry points are registered on driver initialisation, by name of the
shared object's load symbol:

```sh
export AERON_UDP_CHANNEL_OUTGOING_INTERCEPTORS="aeron_transport_security_channel_interceptor_load"
export AERON_UDP_CHANNEL_INCOMING_INTERCEPTORS="aeron_transport_security_channel_interceptor_load"
```

`libaeron_transport_security.so` is made visible via `LD_PRELOAD` or
`AERON_DRIVER_DYNAMIC_LIBRARIES`.

> [!NOTE]
> **Rust Port Architecture & Intentional Wire/Loading Differences:**
> - **Static Rust interceptor dispatch:** `aeron-driver` implements `ChannelInterceptor` (`InterceptorChains` in `crates/aeron-driver/src/interceptor.rs`) with statically registered Rust `InterceptorFactory` implementations (including the built-in `AtsChannelInterceptor` when feature `ats` is enabled). `Context::from_property_store` parses `aeron.udp.channel.outgoing.interceptors`, `aeron.udp.channel.incoming.interceptors`, and `aeron.driver.dynamic.libraries`; configuring an external `.so`/`.dylib`/`.dll` without a matching registered Rust `InterceptorFactory` fails explicitly instead of `dlopen`ing foreign C ABI plugins.
> - **Post-quantum / CNSA 2.0 hardened wire format:** `aeron-ats` implements classical (`classical`), CNSA 2.0 (`cnsa2`), and hybrid ML-KEM-1024 + P-384 + HKDF-SHA384 + ML-DSA-87 / RSA transcript-signed session establishment (`crates/aeron-ats/src/crypto.rs`, `crates/aeron-common/src/ats.rs`), plus AES-256-GCM authenticated control/frame envelopes. Because it hardens ATS with transcript signatures, direction-separated control keys, and PQC suites, it is **intentionally not wire-interoperable** with upstream C `libaeron_transport_security.so`.

## 2. Secure by default

With ATS loaded, every publication and subscription is secured unless its URI says
`ats=false`.

- `ats` is a channel URI param.
- The param is scoped to the transport/channel, but keys and algorithms are scoped to the
  **session and stream**. Distinct sessions on one channel get distinct key material.
- A URI using `ats` on a driver with no interceptors is a hard error.
- Mixing is disallowed in both directions: an `ats=false` publication against an existing
  secured transport errors and the connection is refused, and vice versa.
- A plain (non-ATS) driver is simply invisible to an ATS subscriber: `ATS_SETUP` and
  `ATS_DATA` are filtered, so no image appears.
- An ATS publication is invisible to a plain subscriber for the same reason.

## 3. Keys

### 3.1 Driver identity

Each driver holds one RSA private key, driver-wide, plus any number of peers' RSA public
keys. Only drivers that each know the other's key and pass signature validation can talk.

Keys are PEM files. Multiple public keys concatenate into one file.

```sh
openssl genrsa 4096 > key1.pem
openssl pkey -in key1.pem -pubout > public-key1.pem
```

Private keys are per driver, unique. Public keys come from peers out of band.

### 3.2 Configuration file

`AERON_TRANSPORT_SECURITY_CONF_FILE` names the config file; `AERON_TRANSPORT_SECURITY_CONF_DIR`
is a prefix for every filename including the config file itself.

| Key | Required | Meaning |
|---|---|---|
| `private.key.file` | yes | PEM RSA private key. |
| `public.key.file` | no | PEM, one or more trusted peer public keys. |

```
private.key.file=private-key.pem
public.key.file=public-keys.pem
```

If the default `ats.conf` is not found, the config file must be given explicitly.

### 3.3 Session keys

Per session/stream, each endpoint generates an ephemeral EC key pair, signs the EC public
key with the driver RSA private key, and derives a shared secret via ECDHE. Ephemeral
material is regenerated on either endpoint closing.

## 4. Option headers

ATS rides in **option headers** appended after a normal frame header. This is a
general-purpose, non-ATS-specific mechanism, so it must be built as a first-class frame
feature, not as an ATS special case.

- Headers start on a 4-byte boundary, chain until `frame_length`.
- A header is a 4-byte prefix followed by type-dependent bytes.

```
     0                   1                   2                   3
     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |         Header Length         |I|           Type              |
    +-------------------------------+-+-----------------------------+
    |                       Depends on Type                        ...
```

| Bits | Name | Meaning |
|---|---|---|
| 0-15 | `Header Length` | Total header length **including the prefix**. Full 16-bit field, so 65535 max. |
| 16 | `I` (Ignore) | `1` = a reader may skip an unknown type. `0` = the whole frame must be dropped if the type is unknown. |
| 17-31 | `Type` | 15-bit type. |

### 4.1 Type ranges

| Type | Values | Meaning |
|---|---|---|
| `OPT_HDR_TYPE_RES` | `0x0000` | Reserved. |
| `OPT_HDR_TYPE_ATS` | `0x0001`-`0x02FF` | ATS range. |
| `OPT_HDR_TYPE_ATS_SUITE` | `0x0001` | Cipher suite. |
| `OPT_HDR_TYPE_ATS_RSA_KEY` | `0x0002` | RSA public key, DER. |
| `OPT_HDR_TYPE_ATS_RSA_KEY_ID` | `0x0003` | RSA public key SHA-256 fingerprint. |
| `OPT_HDR_TYPE_ATS_EC_KEY` | `0x0004` | EC public key, DER. |
| `OPT_HDR_TYPE_ATS_EC_SIG` | `0x0005` | EC public key signature. |
| `OPT_HDR_TYPE_ATS_SECRET` | `0x0006` | Encrypted stream secret key. |
| `OPT_HDR_TYPE_COMP` | `0x0300`-`0x03FF` | Reserved for compression. |
| `OPT_HDR_TYPE_EXT` | `0x7FFF` | Extension header. |

Every ATS header sets `I = 0`.

## 5. Header payloads

All ATS headers are `I = 0`, `Length` always includes the 4-byte prefix.

### 5.1 Cipher suite — `0x0001`

Fixed length `8`.

```
    |          Cipher Suite         |        Key Agreement          |
```

| Field | Width | Value |
|---|---|---|
| `Cipher Suite` | uint16 | TLS cipher suite value. `AES_256_GCM_SHA384` = `{ 0x13, 0x02 }` (big-endian `0x1302`), IANA/RFC 8446. |
| `Key Agreement` | uint16 | See below. |

| Key agreement | Value | Meaning |
|---|---|---|
| `KEY_AGREEMENT_TYPE_RES` | `0x0000` | Reserved. |
| `KEY_AGREEMENT_TYPE_ECDHE` | `0x0001` | Ephemeral ECDH, unicast. |
| `KEY_AGREEMENT_TYPE_SHARED` | `0x0100` | Sender-chosen key, encrypted to the receiver's EC public key. Multicast/MDC. |
| `KEY_AGREEMENT_TYPE_EXT` | `0xFFFF` | Extension. |

### 5.2 RSA public key — `0x0002`

Variable length = 4 + DER length. DER bytes follow the prefix.

### 5.3 RSA public key fingerprint — `0x0003`

Fixed length `36`: 32-byte SHA-256 over the RSA public key DER.

### 5.4 EC public key — `0x0004`

Variable length = 4 + DER length. DER bytes follow the prefix.

### 5.5 EC public key signature — `0x0005`

Variable length = 4 + signature length. RSA private-key signature over the EC public key
DER bytes (RSA PKCS#1 v1.5 over SHA-256, unspecified but the only scheme consistent with
the key and header sizes).

### 5.6 Encrypted secret key — `0x0006`

```
    |            Receiver EC Public Key Fingerprint ID              ...   (32 bytes, SHA-256)
    |                       Encrypted Secret Key                   ...
```

- First 32 bytes: SHA-256 of the receiver's EC public key that the secret was encrypted for.
- Remainder: the stream shared key, encrypted with AES-256-GCM under a key derived from the
  two parties' EC keys and pushed through HKDF.

## 6. Key derivation

HKDF per RFC 5869, with an explicit salt and label on every derivation. A silent salt or
label change breaks interoperability.

The shared secret for multicast/MDC travels in `ATS_SETUP`, encrypted by the cipher suite
in use.

## 7. Handshake

```
Sender:   +[SETUP-ATS | DATA]     +SETUP-ATS-KEY
                       \           /           \
Receiver:        +STATUS-SETUP-ATS         +STATUS-ATS
```

Message vocabulary:

| Name | Frame |
|---|---|
| `SETUP-ATS` | `SETUP` with ATS headers: publication public key and signatures |
| `SETUP-ATS-KEY` | `SETUP` with ATS headers plus a shared key encrypted to the subscription's public key |
| `STATUS-SETUP-ATS` | `SM` with the `S` flag set and ATS headers: subscription key and signatures |
| `STATUS-ATS` | `SM` with a blank ATS header — subscription is now secure |

### 7.1 Publication

On receiving a SETUP-eliciting `ATS_SM`, the publication answers with an `ATS_SETUP`
carrying its own RSA public key (or fingerprint) and EC public key, plus, for multicast and
MDC only, the stream shared key encrypted under a key derived from the publication EC key
and the `ATS_SM` EC public key.

An `ATS_SETUP` header set, in wire order:

Cipher suite, RSA public key (DER), RSA key fingerprint, EC public key (DER), EC signature
— plus, for multicast/MDC, the encrypted secret key.

Unicast uses the two EC public keys directly for ECDHE, so no secret header is sent.

### 7.2 Subscription

`ATS_SM` carries, in wire order: cipher suite, RSA public key (DER), RSA key fingerprint,
EC public key (DER), EC signature. Same header set for unicast, multicast and MDC.

On `ATS_DATA` or `ATS_SETUP` the subscription replies with a SETUP-eliciting `ATS_SM`
carrying its own RSA public key (or fingerprint) and EC public key, then waits for the
`ATS_SETUP` and its key material.

SETUP and DATA frames lacking full ATS headers are dropped; the subscription keeps
eliciting with `ATS_SM` until it gets a usable `ATS_SETUP`.

A SETUP-eliciting `SM` that is **not** an `ATS_SM` is dropped.

Non-SETUP-eliciting `ATS_SM`s carry the subscription's RSA public key (and fingerprint)
and EC public key.

## 8. Data framing

```
ATS_DATA header (clear, AAD)
  ├─ IV
  ├─ HMAC tag
  └─ ciphertext: the actual Aeron DATA frames
```

- `ATS_DATA` is a normal `DATA` header shape, but with `term offset = 0` and
  `term id = initial term id`. `frame_length` is the whole frame length.
- The header is used verbatim as the AEAD associated data.
- IV and tag follow the header. GCM with a 96-bit IV and 128-bit tag is the only suite in
  use, but sizes are suite-driven (verify before hard-coding).
- The body is the encrypted original datagram, which may contain several Aeron data frames.

Because the header is AAD and rewritten per datagram, term position is lost on the wire —
that is why offset and term id are zeroed. Reassembly uses the decrypted inner frames.

## 9. Counters

Type ids moved from `70-79` to `65-74`; both ranges must be accepted on read for
pre-`1.49.2` peers.

| Define | Type id |
|---|---|
| `AERON_COUNTER_ATS_TRANSPORTS_TYPE_ID` | 65 |
| `AERON_COUNTER_ATS_DISCARDS_NON_ATS_TYPE_ID` | 66 |
| `AERON_COUNTER_ATS_BYTES_ENCRYPTED_TYPE_ID` | 67 |
| `AERON_COUNTER_ATS_BYTES_DECRYPTED_TYPE_ID` | 68 |
| `AERON_COUNTER_ATS_AEAD_ERRORS_TYPE_ID` | 69 |
| `AERON_COUNTER_ATS_RSA_KEY_UNKNOWN_TYPE_ID` | 70 |
| `AERON_COUNTER_ATS_EC_KEY_SIG_ERRORS_TYPE_ID` | 71 |
| `AERON_COUNTER_ATS_UNICAST_RE_KEYINGS_TYPE_ID` | 72 |
| `AERON_COUNTER_ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID` | 73 |
| `AERON_COUNTER_ATS_DROPPED_SM_TYPE_ID` | 74 |

Also normative: `SETUP.frame_length` must be set correctly **before** the frame enters the
interceptor chain, so the next interceptor sees a truthful length.

## 10. Port plan

1. `crates/aeron-common/src/protocol/ats/`: option-header codec (prefix + per-type
   payloads), suite/key-agreement enums, handshake state per session.
2. Cryptography: RSA-4096 PKCS#1 sign/verify, X25519 or P-256 ECDHE, HKDF-SHA256,
   AES-256-GCM. Binding OpenSSL keeps parity with the reference; `ring`/`aws-lc-rs` are
   acceptable only if DER encodings and KDF outputs match bit for bit.
3. Interceptor chain in `aeron-driver`: symbol loading, per-endpoint registration, ordered
   invocation, abort-on-error.
4. URI `ats` param parsing plus the mixing rules of §2, enforced in the conductor.
5. Counters 65-74 in `system_counters.rs`.

Notes: the chain must be able to grow `frame_length` (RSA key headers are thousands of
bytes), so interceptors need a resize path, not just in-place rewrite. DER buffers for
4096-bit keys are up to ~550 bytes for the key and ~512 for the signature — budget MTU
overrun handling (fragmentation) accordingly.

## 11. Verification checklist

- [ ] Unknown option header with `I = 1` skipped; with `I = 0` whole frame dropped.
- [ ] Headers start on a 4-byte boundary and chain to `frame_length`.
- [ ] `I = 0` on every ATS header.
- [ ] `SETUP.frame_length` correct before entering the chain.
- [ ] `ats=false` against a secured transport errors and refuses the connection.
- [ ] `ats` on a non-ATS driver errors; `ats` on the Java client always errors.
- [ ] Plain subscriber sees no image from an ATS publisher and vice versa.
- [ ] RSA key fingerprint is SHA-256 over DER, 32 bytes.
- [ ] `ATS_DATA` header has term offset 0, term id = initial term id.
- [ ] Tampered ciphertext increments the AEAD error counter and drops the frame.
- [ ] Re-keying occurs on either endpoint closing.
- [ ] Counters land at 65-74.
