# 10 — Compile-Time SBE Domain Mapping

| Field | Value |
|---|---|
| **Crates** | [`sbe-domain-mapper`](../crates/sbe-domain-mapper/), [`sbe-domain-mapper-core`](../crates/sbe-domain-mapper/core/), [`sbe-domain-mapper-macros`](../crates/sbe-domain-mapper/macros/) |
| **Binaries** | None |
| **Cargo features** | None |
| **Extension spec(s)** | [04 — SBE Domain Mapper](../docs/extensions/04-sbe-domain-mapper.md) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

- **Use `sbe-domain-mapper` when:** you have SBE XML message schemas and want compile-time generated Rust **Adapter** (decode `on_fragment` → domain handlers) and **Proxy** (domain calls → SBE encode + `Offer`/`TryClaim`) traits with zero runtime reflection and automatic Cargo rebuild tracking (`include_bytes!`).
- **Do not use `sbe-domain-mapper` when:** schemas are only known dynamically at runtime (use `roxmltree` or hand-written flyweights) or you need zero runtime panics on out-of-range fields inside Proxy sends (Proxy range checks use `assert!`).

---

## Three-Crate Layout

- **`sbe-domain-mapper`:** User-facing dependency re-exporting all proc-macros plus runtime types (`ProxyOfferStrategy`, `SbeError`, `SbeMessageHeader`, `DataView`, `ByteSequenceView`, `AsciiSequenceView`, `wire::read_*`/`write_*`). Has **no** runtime dependency on `aeron-common` or `agrona`.
- **`sbe-domain-mapper-macros`:** Proc-macro crate implementing `#[generate_adapter_base]`, `#[generate_proxy_base]`, helper attribute macros, and `#[derive(SbeDomain)]`.
- **`sbe-domain-mapper-core`:** XML parser (`roxmltree`), Rust source scanner (`syn`), mapping planner (`plan_adapter`, `plan_proxy`), and AST codegen (`emit_adapter_trait`, `emit_proxy_trait`, `emit_file_watches`).

---

## Schema Manifest & Source Discovery

1. **XML Schema Manifest (`SchemaRegistry::load_from_manifest`):**
   - Resolves `resources_dir` relative to `CARGO_MANIFEST_DIR` (default `"src/main/resources"`).
   - Reads `manifest` (default `"sbe-schema-manifest.txt"`), rejecting non-relative manifest paths, `..` traversal, and Windows-rooted paths. Each non-empty, non-`#` line points to an SBE XML schema file keyed by `"{package}.{name}"`.
2. **Rust Source Scanning (`DiscoveredElements::scan_workspace`):**
   - Recursively parses `.rs` files under `scan_paths` (defaults to `["src"]` when empty).
   - **Package isolation:** Elements tagged with `#[sbe_package("pkg")]` are only visible to an adapter/proxy if `"pkg"` appears in `use_elements_from_package` (exception: proxy `#[sbe_path(SELF)]` falls back to `domain_structs`/`domain_accessors` when no exposed `@domain_factory` matches).
3. **Rebuild Watches:** Every read manifest, XML file, and scanned `.rs` file emits `const _: &[u8] = include_bytes!(...)` so Cargo automatically recompiles when schemas or domain types change.

---

## Proc-Macro & Attribute Reference

### `#[generate_adapter_base(...)]` (applied to `struct` or `trait`)

Generates `pub trait <trait_name>` with `fn on_fragment(&mut self, buffer: &[u8], offset: usize, length: usize) -> Result<RetTy, SbeError>`:

| Argument | Default | Meaning |
|---|---|---|
| `class_name` / `trait_name` | `<Ident>Base` | Generated trait identifier. |
| `handler_classes = [...]` | `[]` | Handler types; requires `fn handler_<snake>(&mut self) -> &mut HandlerTy` on impls. |
| `return_type = Type` | `()` | Return type of `on_fragment`; non-unit adds `default_result(&mut self)` and `map_handler_result[_N]`. |
| `use_elements_from_package = [...]` | `[]` | Merged with item-level `#[use_elements_from_package("...")]` attributes. |
| `check_field_values_are_in_range` | `true` | Validates numeric bounds (`Err(SbeError::OutOfRange)`). |
| `prevent_buffer_overruns` | `true` | Validates buffer bounds (`Err(SbeError::BufferOverrun)`). |
| `resources_dir` / `manifest` / `scan_paths` | `"src/main/resources"` / `"sbe-schema-manifest.txt"` / `[]` (`["src"]`) | Schema and Rust element discovery paths. |

Generated trait also adds required hooks when needed: `map_<enum_snake>_null_val` / `map_<enum_snake>_unknown`, `map_<msg>_<group>` for repeating groups, and `supply_<msg>_<param>` for unmapped handler parameters.

### `#[generate_proxy_base(...)]` (applied to `struct` or `trait`)

Generates `pub trait <trait_name>` with default `fn <method>(&mut self, ...) -> i64` senders for each `#[sbe_message]` method on `target_classes`:

| Argument | Default | Meaning |
|---|---|---|
| `class_name` / `trait_name` | `<Ident>Base` | Generated trait identifier. |
| `target_classes = [...]` | `[]` | Traits/structs defining `#[sbe_message]` sender signatures. |
| `offer_strategy` / `proxy_offer_strategy` | `Offer` | `Offer` requires `offer(&mut self, buf: &[u8], off: usize, len: usize) -> i64`. `TryClaim` requires `try_claim(len) -> i64`, `is_try_claim_successful(res) -> bool`, `claimed_buffer(&mut self) -> &mut [u8]`, `claimed_offset(&mut self) -> usize`, `commit(&mut self)`. |
| `check_field_values_are_in_range` / `prevent_buffer_overruns` | `true` / `true` | Range and bounds guards (`assert!` in proxies). |
| `use_elements_from_package` / `resources_dir` / `manifest` / `scan_paths` | *(same as adapter)* | Schema and Rust element discovery paths. |

### Helper & Marker Attributes

- `#[sbe_package("pkg.name")]`: Sets package scope on module/item (defaults to `"default"` if omitted).
- `#[sbe_message("pkg.MsgName")]`: Maps a handler or sender method to an SBE message template.
- `#[domain_factory("pkg.MsgOrComposite")]`: Marks a struct or non-unit function as an adapter constructor.
- `#[value_converter]`: Marks a 1-arg non-unit function converting primitives/`&str`/`&[u8]` to/from domain types.
- `#[data_view_factory]` / `#[data_view_factory(charset = "...")]`: Supplies reusable `DataView` instances (`AsciiSequenceView` / `ByteSequenceView`).
- `#[sbe_path("field")]`, `"composite.field"`, `"set.choice"`, or `SELF` (`SbePath::SELF`): Overrides field mapping or maps a whole struct/composite.
- `#[sbe_enum_case_name("CASE")]`: Maps a Rust enum variant to SBE `<validValue name="CASE">`.
- `#[derive(SbeDomain)]`: Registers helper attributes (`sbe_path`, `sbe_enum_case_name`, `domain_factory`) on structs/enums.

### Mapping Precedence & Runtime Views

- **Resolution order:** `SELF` → repeating group → `<data>` var-length field → dotted `composite.field` / `set.choice` → direct field. Identity Rust types (`i64`, `&str`, `String`, `&[u8]`, `Vec<u8>`) take precedence over `@value_converter`. Proxies strip `get_` / `getCamel` prefixes on accessors/params. Supports `sinceVersion` and `NullVal`.
- **Runtime views:** `DataView` (`wrap`, `as_slice`), `ByteSequenceView`, `AsciiSequenceView` (`as_str`), `SbeMessageHeader` (`ENCODED_LENGTH = 8`, `decode_le`/`be`, `encode_le`/`be`), `SbeError` (`BufferOverrun`, `OutOfRange`, `UnknownTemplate(u16)`, `SchemaIdMismatch`, `InvalidUtf8`, `ClaimFailed(i64)`), and `sbe_domain_mapper::wire` (`read_*` / `write_*` for LE/BE integers & floats).

---

## End-to-End Adapter & Proxy Example

```rust
use aeron_common::logbuffer::ControlledAction;
use sbe_domain_mapper::{
    generate_adapter_base, generate_proxy_base, sbe_package, AsciiSequenceView, SbeDomain,
};

#[sbe_package("com.example.domain")]
pub mod domain {
    use sbe_domain_mapper::{sbe_enum_case_name, sbe_message, sbe_path, SbeDomain};

    #[derive(Debug, Clone, Copy, SbeDomain)]
    pub enum DomainStatus {
        #[sbe_enum_case_name("A")]
        Active,
        NullVal,
        Unknown(u8),
    }

    #[derive(Default)]
    pub struct ParticipantHandler;

    impl ParticipantHandler {
        #[sbe_message("com.example.sbe.AddParticipantCommand")]
        pub fn on_add(&mut self, participant_id: i64, status: DomainStatus) -> bool {
            let _ = (participant_id, status);
            true
        }
    }

    pub trait ParticipantSender {
        #[sbe_message("com.example.sbe.AddParticipantCommand")]
        fn send_add(&mut self, get_participant_id: i64, status: DomainStatus);
    }
}

#[generate_adapter_base(
    class_name = "ParticipantAdapterBase",
    handler_classes = [domain::ParticipantHandler],
    return_type = ControlledAction,
    scan_paths = ["tests/sbe_mapper_tests.rs"]
)]
#[use_elements_from_package("com.example.domain")]
pub struct ParticipantAdapter;

#[generate_proxy_base(
    class_name = "ParticipantProxyBase",
    target_classes = [domain::ParticipantSender],
    offer_strategy = Offer,
    scan_paths = ["tests/sbe_mapper_tests.rs"]
)]
#[use_elements_from_package("com.example.domain")]
pub struct ParticipantProxy;
```

*(Adapted from [`crates/sbe-domain-mapper/tests/sbe_mapper_tests.rs`](../crates/sbe-domain-mapper/tests/sbe_mapper_tests.rs), which also shows `@value_converter`, `@data_view_factory`, `#[sbe_path(SELF)]`, and `TryClaim` into `ManyToOneRingBuffer`.)*

---

## Gotchas, Invariants & Known Limitations

- **Proxy range checks panic (`assert!`)** on `OutOfRange` rather than returning an error (because generated sender methods return `i64`), whereas Adapters return `Err(SbeError::OutOfRange)`.
- **Adapter schema restrictions:** Rejects mixing `littleEndian` and `bigEndian` schemas and duplicate `(schema_id, template_id)` pairs.
- **Unqualified `SELF` struct names:** `domain_structs` / `domain_accessors` index by unqualified struct name, so identically named structs across different scanned modules can collide.
- **`length="0"` primitive restriction:** `schema.rs` rejects `length="0"` primitives on message/composite fields unless inside a `<composite>` `varData` layout (unsigned `length` scalar at offset 0 followed immediately by `varData` `length="0"`).
