use std::collections::BTreeMap;
use std::process::Command;

use aeron_common::concurrent::ring_buffer::{ManyToOneRingBuffer, TRAILER_LENGTH};
use aeron_common::concurrent::{AlignedBuffer, DirectBuffer};
use aeron_common::logbuffer::ControlledAction;
use sbe_domain_mapper::{
    generate_adapter_base, generate_proxy_base, sbe_package, AsciiSequenceView, ByteSequenceView,
    DataView, SbeError, SbeMessageHeader,
};
use sbe_domain_mapper_core::discovery::DiscoveredElements;
use sbe_domain_mapper_core::mapper::{plan_adapter, AdapterConfig};
use sbe_domain_mapper_core::schema::{parse_schema_xml, SchemaRegistry};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InstantMs(pub i64);

#[sbe_package("com.example.converters")]
pub mod converters {
    use super::InstantMs;
    use sbe_domain_mapper::{data_view_factory, value_converter, AsciiSequenceView};

    #[value_converter]
    pub fn to_instant(ts: i64) -> InstantMs {
        InstantMs(ts)
    }

    #[value_converter]
    pub fn from_instant(inst: InstantMs) -> i64 {
        inst.0
    }

    // Should NEVER win over identity `i64 -> i64` when parameter is already `i64`
    #[value_converter]
    pub fn identity_override_bait(x: i64) -> i64 {
        x.wrapping_add(999_999)
    }

    #[data_view_factory(charset = "US-ASCII")]
    pub fn create_ascii_view() -> AsciiSequenceView {
        AsciiSequenceView::new()
    }
}

// Separate unexposed package to test #[use_elements_from_package] isolation
#[sbe_package("com.example.secret")]
pub mod secret_pkg {
    use super::InstantMs;
    use sbe_domain_mapper::value_converter;

    #[value_converter]
    pub fn conflicting_to_instant(ts: i64) -> InstantMs {
        InstantMs(ts + 42)
    }
}

#[sbe_package("com.example.domain")]
pub mod domain {
    use super::InstantMs;
    use sbe_domain_mapper::{AsciiSequenceView, SbeDomain};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, SbeDomain)]
    pub enum DomainStatus {
        #[sbe_enum_case_name("A")]
        Active,
        #[sbe_enum_case_name("I")]
        Inactive,
        #[sbe_enum_case_name("P")]
        Pending,
        NullVal,
        Unknown(u8),
    }

    #[derive(Debug, Clone, PartialEq, Eq, SbeDomain)]
    #[domain_factory("com.example.sbe.ParticipantCreatedEvent")]
    pub struct ParticipantCreatedEvent {
        pub participant_id: i64,
        pub name: String,
        pub payload: Vec<u8>,
    }

    impl ParticipantCreatedEvent {
        pub fn get_participant_id(&self) -> i64 {
            self.participant_id
        }
        #[allow(non_snake_case)]
        pub fn getName(&self) -> &str {
            &self.name
        }
        pub fn payload(&self) -> &[u8] {
            &self.payload
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, SbeDomain)]
    #[domain_factory("com.example.sbe.MyMessage")]
    pub struct Baz {
        #[sbe_path("bazFoo")]
        pub foo: i32,
        #[sbe_path("bazBar")]
        pub bar: i32,
    }

    #[derive(Debug, Clone, PartialEq, Eq, SbeDomain)]
    #[domain_factory("com.example.sbe.MyMessage")]
    pub struct Foo {
        pub bar: i32,
        #[sbe_path(SELF)]
        pub baz: Baz,
    }

    #[derive(Default)]
    pub struct ParticipantHandler {
        pub adds: Vec<(i64, i64, DomainStatus, bool, InstantMs, String, String)>,
        pub created: Vec<ParticipantCreatedEvent>,
        pub foos: Vec<Foo>,
        pub backpressure: bool,
    }

    impl ParticipantHandler {
        #[allow(clippy::too_many_arguments)]
        #[sbe_message("com.example.sbe.AddParticipantCommand")]
        pub fn on_add_participant(
            &mut self,
            participant_id: i64,
            correlation_id: i64,
            status: DomainStatus,
            #[sbe_path("flags.myFlag")] my_flag: bool,
            #[sbe_path("meta.timestamp")] ts: InstantMs,
            code: AsciiSequenceView,
            name: AsciiSequenceView,
        ) -> bool {
            self.adds.push((
                participant_id,
                correlation_id,
                status,
                my_flag,
                ts,
                code.as_str().to_string(),
                name.as_str().to_string(),
            ));
            !self.backpressure
        }

        #[sbe_message("com.example.sbe.ParticipantCreatedEvent")]
        pub fn on_created(&mut self, #[sbe_path(SELF)] event: ParticipantCreatedEvent) -> bool {
            self.created.push(event);
            true
        }

        #[allow(clippy::disallowed_names)]
        #[sbe_message("com.example.sbe.MyMessage")]
        pub fn on_my_message(&mut self, #[sbe_path(SELF)] foo: Foo) -> bool {
            self.foos.push(foo);
            true
        }
    }

    pub trait ParticipantCommandSender {
        #[allow(non_snake_case, clippy::too_many_arguments)]
        #[sbe_message("com.example.sbe.AddParticipantCommand")]
        fn send_add_participant(
            &mut self,
            get_participant_id: i64,
            getCorrelationId: i64,
            status: DomainStatus,
            #[sbe_path("flags.myFlag")] my_flag: bool,
            #[sbe_path("meta.timestamp")] ts: InstantMs,
            code: &str,
            name: AsciiSequenceView,
        );

        #[sbe_message("com.example.sbe.ParticipantCreatedEvent")]
        fn send_created(&mut self, #[sbe_path(SELF)] event: &ParticipantCreatedEvent);

        #[sbe_message("com.example.sbe.MyMessage")]
        fn send_my_message(&mut self, #[sbe_path(SELF)] foo: &Foo);
    }

    pub struct OrderBookHandler {
        pub unmapped_called: bool,
        pub group_called: bool,
    }

    impl OrderBookHandler {
        #[sbe_message("com.example.sbe.OrderBookUpdate")]
        pub fn on_book_update(
            &mut self,
            book_id: i64,
            entries: Vec<i64>,
            custom_extra: String,
        ) {
            let _ = (book_id, entries, custom_extra);
            self.unmapped_called = true;
            self.group_called = true;
        }
    }
}

use domain::{DomainStatus, Foo, OrderBookHandler, ParticipantCreatedEvent, ParticipantHandler};

#[generate_adapter_base(
    class_name = "ParticipantAdapterBase",
    handler_classes = [ParticipantHandler],
    return_type = ControlledAction,
    scan_paths = ["tests/sbe_mapper_tests.rs"]
)]
#[use_elements_from_package("com.example.domain")]
#[use_elements_from_package("com.example.converters")]
pub struct ParticipantAdapter;

#[allow(clippy::too_many_arguments)]
#[generate_proxy_base(
    class_name = "OfferProxyBase",
    target_classes = [ParticipantCommandSender],
    offer_strategy = Offer,
    scan_paths = ["tests/sbe_mapper_tests.rs"]
)]
#[use_elements_from_package("com.example.domain")]
#[use_elements_from_package("com.example.converters")]
pub struct OfferProxy;

#[allow(clippy::too_many_arguments)]
#[generate_proxy_base(
    class_name = "ClaimProxyBase",
    target_classes = [ParticipantCommandSender],
    offer_strategy = TryClaim,
    check_field_values_are_in_range = false,
    prevent_buffer_overruns = false,
    scan_paths = ["tests/sbe_mapper_tests.rs"]
)]
#[use_elements_from_package("com.example.domain")]
#[use_elements_from_package("com.example.converters")]
pub struct ClaimProxy;

#[generate_adapter_base(
    class_name = "OrderBookAdapterBase",
    handler_classes = [OrderBookHandler],
    return_type = (),
    scan_paths = ["tests/sbe_mapper_tests.rs"]
)]
#[use_elements_from_package("com.example.domain")]
pub struct OrderBookAdapter;

struct TestAdapterImpl {
    handler: ParticipantHandler,
}

impl ParticipantAdapterBase for TestAdapterImpl {
    fn handler_participant_handler(&mut self) -> &mut ParticipantHandler {
        &mut self.handler
    }

    fn default_result(&mut self) -> ControlledAction {
        ControlledAction::Continue
    }

    fn map_handler_result(&mut self, handler_result: bool) -> ControlledAction {
        if handler_result {
            ControlledAction::Continue
        } else {
            ControlledAction::Abort
        }
    }

    fn map_domain_status_null_val(&mut self) -> DomainStatus {
        DomainStatus::NullVal
    }

    fn map_domain_status_unknown(&mut self, raw: u8) -> DomainStatus {
        DomainStatus::Unknown(raw)
    }
}

struct TestOfferProxy {
    sent: Vec<Vec<u8>>,
}

impl OfferProxyBase for TestOfferProxy {
    fn offer(&mut self, buffer: &[u8], offset: usize, length: usize) -> i64 {
        self.sent.push(buffer[offset..offset + length].to_vec());
        length as i64
    }
}

struct RingTryClaimProxy {
    rb: ManyToOneRingBuffer,
    backing: AlignedBuffer,
    claim_offset: usize,
    claim_len: usize,
    commit_count: usize,
}

impl RingTryClaimProxy {
    fn new() -> Self {
        let backing = AlignedBuffer::with_capacity(4096 + TRAILER_LENGTH);
        let rb = ManyToOneRingBuffer::new(unsafe { backing.as_atomic_buffer() }).unwrap();
        Self {
            rb,
            backing,
            claim_offset: 0,
            claim_len: 0,
            commit_count: 0,
        }
    }
}

impl ClaimProxyBase for RingTryClaimProxy {
    fn try_claim(&mut self, length: usize) -> i64 {
        match self.rb.try_claim(100, length) {
            Ok(Some(c)) => {
                self.claim_offset = c.offset();
                self.claim_len = c.len();
                std::mem::forget(c);
                self.claim_offset as i64
            }
            _ => -1,
        }
    }

    fn is_try_claim_successful(&self, claim_result: i64) -> bool {
        claim_result > 0
    }

    fn claimed_buffer(&mut self) -> &mut [u8] {
        self.backing.as_mut_slice()
    }

    fn claimed_offset(&mut self) -> usize {
        self.claim_offset
    }

    fn commit(&mut self) {
        self.rb.commit(self.claim_offset);
        self.commit_count += 1;
    }
}

struct TestOrderBookAdapter {
    handler: OrderBookHandler,
}

impl OrderBookAdapterBase for TestOrderBookAdapter {
    fn handler_order_book_handler(&mut self) -> &mut OrderBookHandler {
        &mut self.handler
    }

    fn map_on_book_update_entries(&mut self, _msg_slice: &[u8], _cursor: &mut usize) -> Vec<i64> {
        vec![101, 202]
    }

    fn supply_on_book_update_custom_extra(
        &mut self,
        _msg_slice: &[u8],
        _block_offset: usize,
    ) -> String {
        "custom-extra".to_string()
    }
}

#[test]
fn sbe_01_offer_proxy_and_adapter_roundtrip_all_mapping_features() {
    let mut proxy = TestOfferProxy { sent: Vec::new() };
    let mut name_view = AsciiSequenceView::from_str_bytes("Alice");
    proxy.send_add_participant(
        42,
        123,
        DomainStatus::Active,
        true,
        InstantMs(1_700_000_000_000),
        "CODE01",
        name_view.clone(),
    );

    let event = domain::ParticipantCreatedEvent {
        participant_id: 77,
        name: "Bob UTF-8".to_string(),
        payload: vec![1, 2, 3, 4],
    };
    proxy.send_created(&event);

    let foo = Foo {
        bar: 10,
        baz: domain::Baz { foo: 20, bar: 30 },
    };
    proxy.send_my_message(&foo);

    assert_eq!(proxy.sent.len(), 3);

    let mut adapter = TestAdapterImpl {
        handler: ParticipantHandler::default(),
    };

    // Identity conversion beat `identity_override_bait`: participant_id == 42, not 42 + 999_999!
    for msg in &proxy.sent {
        assert_eq!(
            adapter.on_fragment(msg, 0, msg.len()).unwrap(),
            ControlledAction::Continue
        );
    }

    assert_eq!(adapter.handler.adds.len(), 1);
    assert_eq!(
        adapter.handler.adds[0],
        (
            42,
            123,
            DomainStatus::Active,
            true,
            InstantMs(1_700_000_000_000),
            "CODE01".to_string(),
            "Alice".to_string(),
        )
    );
    assert_eq!(adapter.handler.created, vec![event]);
    assert_eq!(adapter.handler.foos, vec![foo]);

    // Handler returning `false` maps to ControlledAction::Abort (backpressure)
    adapter.handler.backpressure = true;
    assert_eq!(
        adapter
            .on_fragment(&proxy.sent[0], 0, proxy.sent[0].len())
            .unwrap(),
        ControlledAction::Abort
    );

    // Enum NullVal & Unknown fallback methods
    let mut enum_pkt = proxy.sent[0].clone();
    // status byte is at header (8) + participantId (8) + correlationId (8) = 24
    enum_pkt[24] = 0; // nullValue="0"
    adapter.handler.backpressure = false;
    adapter.on_fragment(&enum_pkt, 0, enum_pkt.len()).unwrap();
    assert_eq!(adapter.handler.adds.last().unwrap().2, DomainStatus::NullVal);

    enum_pkt[24] = b'Z'; // unrecognized enum value
    adapter.on_fragment(&enum_pkt, 0, enum_pkt.len()).unwrap();
    assert_eq!(
        adapter.handler.adds.last().unwrap().2,
        DomainStatus::Unknown(b'Z')
    );

    // Clear `name_view` borrow usage check
    name_view.wrap(b"Updated", 0, 7);
    assert_eq!(name_view.as_str(), "Updated");

    // Version 1 MyMessage omits bazBar (sinceVersion="2") -> decoded to SBE nullValue (i32::MIN)!
    let mut v1_pkt = vec![0u8; 8 + 8];
    let hdr = SbeMessageHeader {
        block_length: 8,
        template_id: 3,
        schema_id: 42,
        version: 1,
    };
    v1_pkt[0..8].copy_from_slice(&hdr.encode_le());
    v1_pkt[8..12].copy_from_slice(&111i32.to_le_bytes());
    v1_pkt[12..16].copy_from_slice(&222i32.to_le_bytes());
    adapter.on_fragment(&v1_pkt, 0, v1_pkt.len()).unwrap();
    assert_eq!(
        adapter.handler.foos.last().unwrap(),
        &Foo {
            bar: 111,
            baz: domain::Baz {
                foo: 222,
                bar: i32::MIN,
            },
        }
    );
}

#[test]
fn sbe_02_try_claim_ringbuffer_overrun_and_range_validation() {
    let mut claim_proxy = RingTryClaimProxy::new();
    let event = domain::ParticipantCreatedEvent {
        participant_id: 99,
        name: "TryClaimUser".to_string(),
        payload: vec![9, 8, 7],
    };
    let pos = claim_proxy.send_created(&event);
    assert!(pos > 0);
    assert_eq!(claim_proxy.commit_count, 1);

    let mut decoded_events = Vec::new();
    let mut adapter = TestAdapterImpl {
        handler: ParticipantHandler::default(),
    };
    claim_proxy.rb.read(
        |msg_type, buf, off, len| {
            assert_eq!(msg_type, 100);
            let slice = &buf.as_slice()[off..off + len];
            let res = adapter.on_fragment(slice, 0, slice.len()).unwrap();
            assert_eq!(res, ControlledAction::Continue);
            decoded_events.append(&mut adapter.handler.created);
        },
        1,
    );
    assert_eq!(decoded_events, vec![event]);

    // Truncated message -> BufferOverrun (prevent_buffer_overruns defaults to true)
    let mut offer_proxy = TestOfferProxy { sent: Vec::new() };
    offer_proxy.send_add_participant(
        1,
        5,
        DomainStatus::Pending,
        false,
        InstantMs(1),
        "ABCDEF",
        AsciiSequenceView::from_str_bytes("TestName"),
    );
    let full = &offer_proxy.sent[0];
    assert_eq!(
        adapter.on_fragment(full, 0, full.len() - 2),
        Err(SbeError::BufferOverrun)
    );

    // Out-of-range correlationId (> 1_000_000) -> OutOfRange (check_field_values_are_in_range defaults to true)
    let mut bad_range = full.clone();
    bad_range[16..24].copy_from_slice(&(2_000_000i64).to_le_bytes());
    assert_eq!(
        adapter.on_fragment(&bad_range, 0, bad_range.len()),
        Err(SbeError::OutOfRange)
    );

    // Repeating groups & unmapped params produce required trait methods
    let mut ob_adapter = TestOrderBookAdapter {
        handler: OrderBookHandler {
            unmapped_called: false,
            group_called: false,
        },
    };
    let mut ob_pkt = vec![0u8; 8 + 8];
    ob_pkt[0..8].copy_from_slice(
        &SbeMessageHeader {
            block_length: 8,
            template_id: 4,
            schema_id: 42,
            version: 2,
        }
        .encode_le(),
    );
    ob_adapter.on_fragment(&ob_pkt, 0, ob_pkt.len()).unwrap();
    assert!(ob_adapter.handler.unmapped_called && ob_adapter.handler.group_called);

    let mut bview = ByteSequenceView::new();
    bview.wrap(&[10, 20, 30], 1, 2);
    assert_eq!(bview.as_slice(), &[20, 30]);
}

#[test]
fn sbe_03_core_error_rules_and_compile_fail_smoke() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let reg = SchemaRegistry::load_from_manifest(
        manifest_dir,
        "src/main/resources",
        "sbe-schema-manifest.txt",
    )
    .unwrap();
    let discovered =
        DiscoveredElements::scan_workspace(manifest_dir, &["tests/sbe_mapper_tests.rs".into()])
            .unwrap();

    // 1. Missing message names the message
    let err = reg.lookup_message("com.example.sbe.DoesNotExist").unwrap_err();
    assert!(err.contains("DoesNotExist"), "err={err}");

    // 2. Non-relative manifest path rejected
    let tmp_res = std::env::temp_dir().join(format!("sbe-bad-manifest-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_res).unwrap();
    std::fs::write(tmp_res.join("bad-manifest.txt"), "/etc/passwd\n").unwrap();
    let manifest_err =
        SchemaRegistry::load_from_manifest(&tmp_res, ".", "bad-manifest.txt").unwrap_err();
    assert!(manifest_err.contains("must be relative"), "manifest_err={manifest_err}");
    let _ = std::fs::remove_dir_all(&tmp_res);

    // 3. Ambiguity when both `com.example.converters` and `com.example.secret` are exposed
    let amb_err = plan_adapter(
        AdapterConfig {
            trait_name: "AmbAdapter".into(),
            handler_classes: vec!["ParticipantHandler".into()],
            return_ty_str: Some("ControlledAction".into()),
            return_ty: Some(syn::parse_str("ControlledAction").unwrap()),
            use_packages: vec![
                "com.example.domain".into(),
                "com.example.converters".into(),
                "com.example.secret".into(),
            ],
            check_field_values_are_in_range: true,
            prevent_buffer_overruns: true,
            resources_dir: "src/main/resources".into(),
            manifest_file: "sbe-schema-manifest.txt".into(),
            scan_paths: vec!["tests/sbe_mapper_tests.rs".into()],
        },
        &reg,
        &discovered,
    )
    .unwrap_err();
    assert!(amb_err.contains("ambiguous"), "amb_err={amb_err}");

    // 4. Charset mismatch between @DataViewFactory(charset="US-ASCII") and UTF-8 field excludes factory
    let mut xml_map = BTreeMap::new();
    let xml = r#"
    <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="com.example.charset" id="7" version="0" byteOrder="littleEndian">
      <types>
        <composite name="varUtf8Encoding">
          <type name="length" primitiveType="uint32"/>
          <type name="varData" primitiveType="uint8" length="0" characterEncoding="UTF-8"/>
        </composite>
      </types>
      <sbe:message name="Utf8Msg" id="1">
        <data name="text" id="1" type="varUtf8Encoding"/>
      </sbe:message>
    </sbe:messageSchema>"#;
    parse_schema_xml(xml, &mut xml_map).unwrap();
    let charset_reg = SchemaRegistry {
        messages: xml_map,
        watched_files: Vec::new(),
    };
    let d = DiscoveredElements {
        data_view_factories: discovered.data_view_factories.clone(),
        handlers: [(
            "Utf8Handler".into(),
            sbe_domain_mapper_core::discovery::HandlerOrTargetSpec {
            package: "com.example.charset".into(),
            type_name: "Utf8Handler".into(),
            methods: vec![sbe_domain_mapper_core::discovery::MessageMethodSpec {
                message_fqn: "com.example.charset.Utf8Msg".into(),
                method_name: "on_utf8".into(),
                params: vec![sbe_domain_mapper_core::discovery::ParamSpec {
                    name: "text".into(),
                    ty_str: "AsciiSequenceView".into(),
                    ty: syn::parse_str("AsciiSequenceView").unwrap(),
                    sbe_path: None,
                    is_self_path: false,
                }],
                return_ty_str: None,
                return_ty: None,
            }],
        },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let charset_plan = plan_adapter(
        AdapterConfig {
            trait_name: "CharsetAdapter".into(),
            handler_classes: vec!["Utf8Handler".into()],
            return_ty_str: None,
            return_ty: None,
            use_packages: vec!["com.example.converters".into()],
            check_field_values_are_in_range: true,
            prevent_buffer_overruns: true,
            resources_dir: "src/main/resources".into(),
            manifest_file: "sbe-schema-manifest.txt".into(),
            scan_paths: vec![],
        },
        &charset_reg,
        &d,
    )
    .unwrap();
    // Because US-ASCII factory was excluded on UTF-8 field, `text` becomes Unmapped rather than bound!
    assert!(matches!(
        charset_plan.messages[0].bindings[0].binding,
        sbe_domain_mapper_core::mapper::BoundLeaf::Unmapped { .. }
    ));

    // 5. Real compile-fail check via proc-macro expansion inside isolated temp file
    let bad_src = std::env::temp_dir().join(format!("sbe-fail-{}.rs", std::process::id()));
    let bad_code = format!(
        r#"
use sbe_domain_mapper::{{generate_adapter_base, sbe_message}};
pub struct BadHandler;
impl BadHandler {{
    #[sbe_message("com.example.sbe.MissingMessageXYZ")]
    pub fn on_missing(&mut self) {{}}
}}
#[generate_adapter_base(
    class_name = "BadAdapterBase",
    handler_classes = [BadHandler],
    resources_dir = "{}",
    scan_paths = ["{}"]
)]
pub struct BadAdapter;
fn main() {{}}
"#,
        manifest_dir
            .join("src")
            .join("main")
            .join("resources")
            .to_string_lossy()
            .replace('\\', "/"),
        bad_src.to_string_lossy().replace('\\', "/")
    );
    std::fs::write(&bad_src, bad_code).unwrap();
    let macros_rlib = {
        let target_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target/debug");
        target_dir
    };
    let sbe_lib = macros_rlib.join("libsbe_domain_mapper.rlib");
    let deps_dir = macros_rlib.join("deps");
    if sbe_lib.exists() {
        let out = Command::new("rustc")
            .arg("--edition=2021")
            .arg("--crate-type=bin")
            .arg("--extern")
            .arg(format!("sbe_domain_mapper={}", sbe_lib.display()))
            .arg("-L")
            .arg(format!("dependency={}", deps_dir.display()))
            .arg("-o")
            .arg(bad_src.with_extension("out"))
            .arg(&bad_src)
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected compile failure for missing SBE message");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("MissingMessageXYZ"),
            "stderr should name missing message: {stderr}"
        );
    }
    let _ = std::fs::remove_file(&bad_src);
    let _ = std::fs::remove_file(bad_src.with_extension("out"));
}

#[derive(sbe_domain_mapper::SbeDomain, Debug, Clone, PartialEq, Eq)]
#[domain_factory("com.example.sbe.ParticipantCreatedEvent")]
struct DerivedEvent {
    #[sbe_path("participantId")]
    id: i64,
}

#[derive(sbe_domain_mapper::SbeDomain, Debug, Clone, Copy, PartialEq, Eq)]
enum DerivedStatus {
    #[sbe_enum_case_name("A")]
    Active,
    NullVal,
}

struct StandaloneMethodHolder {
    last_bar: i32,
}

impl StandaloneMethodHolder {
    #[sbe_domain_mapper::sbe_message("com.example.sbe.MyMessage")]
    fn on_my_msg(&mut self, #[sbe_path("bar")] bar_val: i32) {
        self.last_bar = bar_val;
    }
}

#[test]
fn sbe_04_runtime_views_standalone_macros_and_live_generated_code() {
    use sbe_domain_mapper::{BorrowedAsciiSliceView, BorrowedByteSliceView, DataViewRef};

    // 1. BorrowedByteSliceView & BorrowedAsciiSliceView zero-copy DataViewRef<'a>
    let raw_bytes = [0u8, b'H', b'i', 0xffu8];
    let mut bv = BorrowedByteSliceView::new();
    bv.wrap_ref(&raw_bytes, 1, 3);
    assert_eq!(bv.as_bytes(), &[b'H', b'i', 0xffu8]);

    let mut av = BorrowedAsciiSliceView::new();
    av.wrap_ref(&raw_bytes, 1, 2);
    assert_eq!(av.as_str().unwrap(), "Hi");
    av.wrap_ref(&raw_bytes, 1, 3);
    assert!(matches!(av.as_str(), Err(SbeError::InvalidUtf8)));

    // Verify SbeDomain & standalone method attr stripping compile and behave cleanly
    let ev = DerivedEvent { id: 42 };
    assert_eq!(ev.id, 42);
    assert_eq!(DerivedStatus::Active as u8, 0);
    assert_eq!(DerivedStatus::NullVal as u8, 1);
    let mut holder = StandaloneMethodHolder { last_bar: 0 };
    holder.on_my_msg(99);
    assert_eq!(holder.last_bar, 99);

    // 2. End-to-end compile & execute test for generated code (custom headerType, constants, multi-byte arrays,
    // dropped nullValues, TryClaim abort & overrun, versioned repeating group, ASCII check, and ByVal/ByRef converter coercion)
    let tmp = std::env::temp_dir().join(format!("sbe-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("r1")).unwrap();
    std::fs::create_dir_all(tmp.join("r2")).unwrap();

    let xml_a = r#"
    <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="w5" id="88" version="2" headerType="customHdr" byteOrder="bigEndian">
      <types>
        <composite name="customHdr">
          <type name="blockLength" primitiveType="uint16" offset="0"/>
          <type name="templateId" primitiveType="uint32" offset="2"/>
          <type name="schemaId" primitiveType="uint16" offset="6"/>
          <type name="version" primitiveType="uint16" offset="8"/>
        </composite>
        <composite name="groupSizeEncoding">
          <type name="blockLength" primitiveType="uint16"/>
          <type name="numInGroup" primitiveType="uint16"/>
        </composite>
        <composite name="varAscii">
          <type name="length" primitiveType="uint8"/>
          <type name="varData" primitiveType="uint8" length="0" characterEncoding="US-ASCII"/>
        </composite>
        <type name="ConstTag" primitiveType="char" length="4" presence="constant">W5</type>
        <type name="ArrU16" primitiveType="uint16" length="3" minValue="1" maxValue="900"/>
        <type name="OptI32" primitiveType="int32" presence="optional"/>
        <enum name="Side" encodingType="uint8" nullValue="255">
          <validValue name="BUY">1</validValue>
          <validValue name="SELL">2</validValue>
        </enum>
      </types>
      <sbe:message name="Wave5Msg" id="101">
        <field name="tag" id="1" type="ConstTag"/>
        <field name="side" id="2" type="Side" presence="constant" valueRef="Side.SELL"/>
        <field name="nums" id="3" type="ArrU16"/>
        <field name="scaled" id="4" type="int64"/>
        <field name="optDropped" id="5" type="OptI32"/>
        <field name="enumDropped" id="6" type="Side"/>
        <field name="v3Only" id="7" type="float" sinceVersion="3"/>
        <group name="items" id="8" sinceVersion="2">
          <field name="id" id="9" type="uint32"/>
        </group>
        <data name="note" id="10" type="varAscii"/>
      </sbe:message>
    </sbe:messageSchema>"#;
    std::fs::write(tmp.join("r1/manifest.txt"), "a.xml\n").unwrap();
    std::fs::write(tmp.join("r2/a.xml"), xml_a).unwrap();

    let registry = sbe_domain_mapper_core::schema::SchemaRegistry::load_from_manifests(
        &tmp,
        &["r1".into(), "r2".into()],
        "manifest.txt",
    )
    .unwrap();

    let handler_src = r#"
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Side { Buy, Sell, NullVal, Unknown(u8) }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WrappedNum(pub i64);
    #[value_converter]
    pub fn wrap_ref_to_val(v: &i64) -> WrappedNum { WrappedNum(*v) }
    #[value_converter]
    pub fn unwrap_val_to_ref(w: WrappedNum) -> i64 { w.0 }

    pub struct W5Handler {
        pub called: bool,
        pub last_tag: String,
        pub last_side: Option<Side>,
        pub last_nums: [u16; 3],
        pub last_scaled: i64,
        pub last_opt: i32,
        pub last_enum_drop: Option<Side>,
        pub last_flt_nan: bool,
        pub last_items: Vec<u32>,
        pub last_note: String,
    }
    impl W5Handler {
        #[sbe_message("w5.Wave5Msg")]
        pub fn on_w5(
            &mut self,
            tag: &str,
            side: Side,
            nums: [u16; 3],
            scaled: WrappedNum,
            opt_dropped: i32,
            enum_dropped: Side,
            v3_only: f32,
            items: Vec<u32>,
            note: &str,
        ) {
            self.called = true;
            self.last_tag = tag.to_string();
            self.last_side = Some(side);
            self.last_nums = nums;
            self.last_scaled = scaled.0;
            self.last_opt = opt_dropped;
            self.last_enum_drop = Some(enum_dropped);
            self.last_flt_nan = v3_only.is_nan();
            self.last_items = items;
            self.last_note = note.to_string();
        }
    }
    pub trait W5Sender {
        #[sbe_message("w5.Wave5Msg")]
        fn send_w5(
            &mut self,
            nums: [u16; 3],
            scaled: WrappedNum,
            note: &str,
        );
    }
    "#;
    let handler_path = tmp.join("model.rs");
    std::fs::write(&handler_path, handler_src).unwrap();
    let discovered = sbe_domain_mapper_core::discovery::DiscoveredElements::scan_workspace(
        &tmp,
        &["model.rs".into()],
    )
    .unwrap();

    let a_plan = sbe_domain_mapper_core::mapper::plan_adapter(
        sbe_domain_mapper_core::mapper::AdapterConfig {
            trait_name: "W5AdapterBase".into(),
            handler_classes: vec!["W5Handler".into()],
            return_ty_str: None,
            return_ty: None,
            use_packages: vec!["default".into()],
            check_field_values_are_in_range: true,
            prevent_buffer_overruns: true,
            resources_dir: "r1".into(),
            manifest_file: "manifest.txt".into(),
            scan_paths: vec![],
        },
        &registry,
        &discovered,
    )
    .unwrap();
    let p_plan = sbe_domain_mapper_core::mapper::plan_proxy(
        sbe_domain_mapper_core::mapper::ProxyConfig {
            trait_name: "W5ProxyBase".into(),
            target_classes: vec!["W5Sender".into()],
            offer_strategy: sbe_domain_mapper_core::mapper::OfferStrategy::TryClaim,
            use_packages: vec!["default".into()],
            check_field_values_are_in_range: true,
            prevent_buffer_overruns: true,
            resources_dir: "r1".into(),
            manifest_file: "manifest.txt".into(),
            scan_paths: vec![],
        },
        &registry,
        &discovered,
    )
    .unwrap();

    let a_code = sbe_domain_mapper_core::emit_adapter_trait(&a_plan).to_string();
    let p_code = sbe_domain_mapper_core::emit_proxy_trait(&p_plan, &discovered).to_string();

    let e2e_rs = tmp.join("e2e_main.rs");
    let full_src = format!(
        r#"
use sbe_domain_mapper::SbeError;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {{ Buy, Sell, NullVal, Unknown(u8) }}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedNum(pub i64);
pub fn wrap_ref_to_val(v: &i64) -> WrappedNum {{ WrappedNum(*v) }}
pub fn unwrap_val_to_ref(w: WrappedNum) -> i64 {{ w.0 }}
pub struct W5Handler {{
    pub called: bool, pub last_tag: String, pub last_side: Option<Side>, pub last_nums: [u16; 3],
    pub last_scaled: i64, pub last_opt: i32, pub last_enum_drop: Option<Side>, pub last_flt_nan: bool,
    pub last_items: Vec<u32>, pub last_note: String,
}}
impl W5Handler {{
    pub fn on_w5(&mut self, tag: &str, side: Side, nums: [u16; 3], scaled: WrappedNum, opt_dropped: i32, enum_dropped: Side, v3_only: f32, items: Vec<u32>, note: &str) {{
        self.called = true; self.last_tag = tag.to_string(); self.last_side = Some(side); self.last_nums = nums;
        self.last_scaled = scaled.0; self.last_opt = opt_dropped; self.last_enum_drop = Some(enum_dropped);
        self.last_flt_nan = v3_only.is_nan(); self.last_items = items; self.last_note = note.to_string();
    }}
}}
{a_code}
{p_code}

struct MockClaimProxy {{
    buf: Vec<u8>,
    try_claims: usize,
    commits: usize,
    aborts: usize,
    small_buf: bool,
}}
impl W5ProxyBase for MockClaimProxy {{
    fn try_claim(&mut self, len: usize) -> i64 {{
        self.try_claims += 1;
        if self.small_buf {{ self.buf = vec![0u8; len.saturating_sub(2)]; }} else {{ self.buf = vec![0u8; len]; }}
        1
    }}
    fn is_try_claim_successful(&self, claim_result: i64) -> bool {{ claim_result > 0 }}
    fn claimed_buffer(&mut self) -> &mut [u8] {{ &mut self.buf }}
    fn claimed_offset(&mut self) -> usize {{ 0 }}
    fn commit(&mut self) {{ self.commits += 1; }}
    fn abort(&mut self) {{ self.aborts += 1; }}
}}
struct MyAdapter {{ h: W5Handler }}
impl W5AdapterBase for MyAdapter {{
    fn handler_w5_handler(&mut self) -> &mut W5Handler {{ &mut self.h }}
    fn map_side_null_val(&mut self) -> Side {{ Side::NullVal }}
    fn map_side_unknown(&mut self, raw: u8) -> Side {{ Side::Unknown(raw) }}
    fn map_on_w5_items(&mut self, slice: &[u8], cursor: &mut usize) -> Vec<u32> {{
        let cnt = u16::from_be_bytes([slice[*cursor + 2], slice[*cursor + 3]]) as usize;
        let blk = u16::from_be_bytes([slice[*cursor], slice[*cursor + 1]]) as usize;
        *cursor += 4 + cnt * blk;
        Vec::new()
    }}
    fn absent_on_w5_items(&mut self) -> Vec<u32> {{ vec![999] }}
}}

fn main() {{
    let mut p = MockClaimProxy {{ buf: Vec::new(), try_claims: 0, commits: 0, aborts: 0, small_buf: false }};
    // 1. Happy path round-trip (custom 10-byte BE header + constant tag/side + [10,20,30] BE array + dropped nullValue + version-gated f32 NAN)
    p.send_w5([10, 20, 30], WrappedNum(777), "ok");
    assert_eq!((p.try_claims, p.commits, p.aborts), (1, 1, 0));

    let mut a = MyAdapter {{ h: W5Handler {{ called: false, last_tag: String::new(), last_side: None, last_nums: [0; 3], last_scaled: 0, last_opt: 0, last_enum_drop: None, last_flt_nan: false, last_items: vec![], last_note: String::new() }} }};
    a.on_fragment(&p.buf, 0, p.buf.len()).unwrap();
    assert!(a.h.called);
    assert_eq!(a.h.last_tag, "W5");
    assert_eq!(a.h.last_side, Some(Side::Sell));
    assert_eq!(a.h.last_nums, [10, 20, 30]);
    assert_eq!(a.h.last_scaled, 777);
    assert_eq!(a.h.last_opt, i32::MIN);
    assert_eq!(a.h.last_enum_drop, Some(Side::NullVal));
    assert!(a.h.last_flt_nan);
    assert_eq!(a.h.last_note, "ok");

    // 2. Truncated block_length when header.version >= sinceVersion returns Err(BufferOverrun)
    let mut bad_blk = p.buf.clone();
    bad_blk[0..2].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(a.on_fragment(&bad_blk, 0, bad_blk.len()), Err(SbeError::BufferOverrun));

    // 3. Version < sinceVersion calls absent_on_w5_items()
    let mut v1_pkt = p.buf[..10 + 23].to_vec();
    v1_pkt.push(1);
    v1_pkt.push(b'a');
    v1_pkt[8..10].copy_from_slice(&1u16.to_be_bytes());
    a.on_fragment(&v1_pkt, 0, v1_pkt.len()).unwrap();
    assert_eq!(a.h.last_items, vec![999]);

    // 4. Pre-claim check prevents try_claim when range is invalid
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{
        p.send_w5([0, 20, 30], WrappedNum(1), "ok");
    }}));
    assert!(res.is_err());
    assert_eq!(p.try_claims, 1, "out-of-range array must fail before try_claim");

    // 5. Claim buffer overrun triggers abort()
    p.small_buf = true;
    let res2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{
        p.send_w5([10, 20, 30], WrappedNum(1), "ok");
    }}));
    assert!(res2.is_err());
    assert_eq!(p.aborts, 1, "overrun must trigger abort()");
}}
"#
    );
    std::fs::write(&e2e_rs, full_src).unwrap();

    let target_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/debug");
    let deps_dir = target_dir.join("deps");
    let direct_rlib = target_dir.join("libsbe_domain_mapper.rlib");
    let mut candidates: Vec<std::path::PathBuf> = std::fs::read_dir(&deps_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("libsbe_domain_mapper-") && n.ends_with(".rlib"))
                .unwrap_or(false)
        })
        .collect();
    if direct_rlib.exists() {
        candidates.push(direct_rlib);
    }
    candidates.sort_by_key(|p| {
        p.metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });
    let rlib_path = candidates.pop();

    if let Some(sbe_rlib) = rlib_path {
        let bin_out = tmp.join("e2e_bin");
        let compile = Command::new("rustc")
            .arg("--edition=2021")
            .arg("--crate-type=bin")
            .arg("-D")
            .arg("warnings")
            .arg("--extern")
            .arg(format!("sbe_domain_mapper={}", sbe_rlib.display()))
            .arg("-L")
            .arg(format!("dependency={}", deps_dir.display()))
            .arg("-o")
            .arg(&bin_out)
            .arg(&e2e_rs)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "generated e2e compile failed:\n{}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = Command::new(&bin_out).output().unwrap();
        assert!(
            run.status.success(),
            "generated e2e binary panicked:\n{}",
            String::from_utf8_lossy(&run.stderr)
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
