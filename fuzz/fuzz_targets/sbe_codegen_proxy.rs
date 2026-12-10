#![cfg_attr(feature = "libfuzzer", no_main)]

use std::collections::BTreeMap;

use sbe_domain_mapper_core::discovery::{
    DiscoveredElements, HandlerOrTargetSpec, MessageMethodSpec, ParamSpec,
};
use sbe_domain_mapper_core::emit_proxy_trait;
use sbe_domain_mapper_core::mapper::{plan_proxy, OfferStrategy, ProxyConfig};
use sbe_domain_mapper_core::schema::parse_schema_xml;

fn fuzz_xml_and_proxy(xml: &str) {
    let mut messages = BTreeMap::new();
    if parse_schema_xml(xml, &mut messages).is_err() || messages.is_empty() {
        return;
    }

    let Some((fqn, msg)) = messages.iter().next() else {
        return;
    };

    let mut discovered = DiscoveredElements::default();
    let params: Vec<ParamSpec> = msg
        .fields
        .iter()
        .take(4)
        .filter_map(|f| {
            let sbe_domain_mapper_core::schema::TypeRef::Primitive(p) = &f.ty else {
                return None;
            };
            if p.length != 1 {
                return None;
            }
            let ty_str = p.primitive.rust_ident().to_string();
            ParamSpec::from_type_str(f.name.clone(), ty_str)
        })
        .collect();

    discovered.handlers.insert(
        "FuzzProxyTarget".to_string(),
        HandlerOrTargetSpec {
            package: "fuzz".to_string(),
            type_name: "FuzzProxyTarget".to_string(),
            methods: vec![MessageMethodSpec {
                message_fqn: fqn.clone(),
                method_name: "send_fuzz".to_string(),
                params,
                return_ty_str: None,
                return_ty: None,
            }],
        },
    );

    let registry = sbe_domain_mapper_core::schema::SchemaRegistry {
        messages,
        watched_files: Vec::new(),
    };
    let cfg = ProxyConfig {
        trait_name: "FuzzProxy".to_string(),
        target_classes: vec!["FuzzProxyTarget".to_string()],
        offer_strategy: OfferStrategy::Offer,
        use_packages: vec!["fuzz".to_string()],
        check_field_values_are_in_range: true,
        prevent_buffer_overruns: true,
        resources_dir: ".".to_string(),
        manifest_file: "manifest.txt".to_string(),
        scan_paths: Vec::new(),
    };
    if let Ok(plan) = plan_proxy(cfg, &registry, &discovered) {
        let tokens = emit_proxy_trait(&plan, &discovered);
        let _ = tokens.to_string();
    }
}

fn fuzz_one(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        fuzz_xml_and_proxy(s);
    } else {
        let lossy = String::from_utf8_lossy(data);
        fuzz_xml_and_proxy(&lossy);
    }
}

fn build_seeds() -> Vec<Vec<u8>> {
    vec![
        br#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="Ping" id="1"><field name="seq" id="1" type="uint64"/></sbe:message></sbe:messageSchema>"#.to_vec(),
        br#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="ConstTag" primitiveType="char" length="8" presence="constant">TAG</type></types><sbe:message name="M" id="2"><field name="tag" id="1" type="ConstTag"/><field name="qty" id="2" type="int32"/></sbe:message></sbe:messageSchema>"#.to_vec(),
    ]
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    aeron_fuzz::run_target("sbe_codegen_proxy", build_seeds(), &[], 16_384, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
