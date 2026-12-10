use std::collections::{BTreeMap, BTreeSet};

use syn::Type;

use crate::discovery::{
    normalize_type, DataViewFactorySpec, DiscoveredElements, DomainFactoryKind, DomainFactorySpec,
    EnumMappingSpec, MessageMethodSpec, ParamSpec, ValueConverterSpec,
};
use crate::schema::{
    ByteOrder, DataField, EnumDef, MessageHeaderLayout, MessageSchema, Presence, PrimitiveKind,
    PrimitiveTypeDef, SchemaRegistry, TypeRef,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferStrategy {
    Offer,
    TryClaim,
}

#[derive(Debug, Clone)]
pub struct AdapterConfig {
    pub trait_name: String,
    pub handler_classes: Vec<String>,
    pub return_ty_str: Option<String>,
    pub return_ty: Option<Type>,
    pub use_packages: Vec<String>,
    pub check_field_values_are_in_range: bool,
    pub prevent_buffer_overruns: bool,
    pub resources_dir: String,
    pub manifest_file: String,
    pub scan_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub trait_name: String,
    pub target_classes: Vec<String>,
    pub offer_strategy: OfferStrategy,
    pub use_packages: Vec<String>,
    pub check_field_values_are_in_range: bool,
    pub prevent_buffer_overruns: bool,
    pub resources_dir: String,
    pub manifest_file: String,
    pub scan_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixedArrayRepr {
    StrSlice,
    OwnedString,
    ByteSlice,
    OwnedBytes,
    ByteArray(usize),
    ByteArrayRef(usize),
    PrimArray(PrimitiveKind, usize),
    PrimArrayRef(PrimitiveKind, usize),
    PrimVec(PrimitiveKind),
    PrimSlice(PrimitiveKind),
}

#[derive(Debug, Clone)]
pub struct ConverterCall {
    pub fn_path: String,
    pub has_self_receiver: bool,
    pub owner_type_path: Option<String>,
    pub takes_ref: bool,
    pub returns_ref: bool,
}

#[derive(Debug, Clone)]
pub enum BoundLeaf {
    PrimitiveBlock {
        offset: usize,
        since_version: u16,
        def: PrimitiveTypeDef,
        byte_order: ByteOrder,
        converter: Option<ConverterCall>,
        expected_ty: Type,
        is_bitset: bool,
    },
    FixedArray {
        offset: usize,
        since_version: u16,
        def: PrimitiveTypeDef,
        byte_order: ByteOrder,
        repr: FixedArrayRepr,
        const_bytes: Option<Vec<u8>>,
        as_string: bool,
        as_owned_string: bool,
        as_owned_vec: bool,
        view_factory: Option<DataViewFactorySpec>,
        converter: Option<ConverterCall>,
        expected_ty: Type,
    },
    BitChoice {
        offset: usize,
        since_version: u16,
        encoding: PrimitiveKind,
        byte_order: ByteOrder,
        bit_index: u32,
    },
    EnumField {
        offset: usize,
        since_version: u16,
        const_enum_value: Option<i128>,
        enum_def: EnumDef,
        enum_spec: EnumMappingSpec,
        byte_order: ByteOrder,
        enum_ty: Type,
    },
    VarData {
        data_index: usize,
        field: DataField,
        byte_order: ByteOrder,
        as_owned_string: bool,
        as_bytes: bool,
        as_owned_vec: bool,
        view_factory: Option<DataViewFactorySpec>,
        converter: Option<ConverterCall>,
        expected_ty: Type,
    },
    CompositeFactory {
        base_offset: usize,
        since_version: u16,
        factory: DomainFactorySpec,
        bindings: Vec<BoundParam>,
    },
    SelfMessageFactory {
        factory: DomainFactorySpec,
        bindings: Vec<BoundParam>,
    },
    RepeatingGroup {
        group_name: String,
        since_version: u16,
        target_ty: Type,
    },
    Unmapped {
        param_name: String,
        target_ty: Type,
    },
}

#[derive(Debug, Clone)]
pub struct BoundParam {
    pub param_name: String,
    pub param_ty: Type,
    pub param_ty_str: String,
    pub accessor_method: Option<String>,
    pub binding: BoundLeaf,
}

#[derive(Debug, Clone)]
pub struct MappedMessage {
    pub schema: MessageSchema,
    pub handler_type_name: String,
    pub method: MessageMethodSpec,
    pub bindings: Vec<BoundParam>,
    pub needs_return_mapper: bool,
}

pub type UsedEnumEntry = (EnumDef, EnumMappingSpec, ByteOrder, Type);

#[derive(Debug, Clone)]
pub struct AdapterPlan {
    pub config: AdapterConfig,
    pub header_layout: MessageHeaderLayout,
    pub handlers: Vec<(String, String)>, // (type_name, fn_suffix)
    pub messages: Vec<MappedMessage>,
    pub used_enums: BTreeMap<String, UsedEnumEntry>,
    pub return_mappers: Vec<(String, Type)>, // distinct handler return types needing map_handler_result
    pub needs_default_result: bool,
}

#[derive(Debug, Clone)]
pub struct ProxyPlan {
    pub config: ProxyConfig,
    pub messages: Vec<MappedMessage>,
    pub used_enums: BTreeMap<String, UsedEnumEntry>,
}

pub fn strip_raw_prefix(s: &str) -> &str {
    s.strip_prefix("r#").unwrap_or(s)
}

pub fn normalize_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in strip_raw_prefix(s).chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

pub fn strip_get_prefix(s: &str) -> &str {
    let s = strip_raw_prefix(s);
    if let Some(rest) = s.strip_prefix("get_") {
        return rest;
    }
    if let Some(rest) = s.strip_prefix("get") {
        if rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            return rest;
        }
    }
    s
}

pub fn to_snake_case(s: &str) -> String {
    let s = strip_raw_prefix(s);
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

pub fn strip_ref_prefix(ty_str: &str) -> &str {
    let mut s = ty_str.trim();
    while let Some(rest) = s.strip_prefix('&') {
        let mut r = rest.trim_start();
        if r.starts_with('\'') {
            if let Some(pos) = r.find(|c: char| c.is_whitespace()) {
                r = r[pos..].trim_start();
            }
        }
        if let Some(after_mut) = r.strip_prefix("mut") {
            if after_mut.is_empty()
                || after_mut.starts_with(|c: char| c.is_whitespace() || c == '&' || c == '(')
            {
                r = after_mut.trim_start();
            }
        }
        s = r;
    }
    s
}

pub fn is_same_type(a: &str, b: &str) -> bool {
    a.replace(" ", "") == b.replace(" ", "")
}

fn validate_trait_ident(name: &str) -> Result<(), String> {
    let clean = strip_raw_prefix(name);
    if matches!(clean, "self" | "super" | "crate" | "Self" | "_") {
        return Err(format!("invalid trait_name '{name}'"));
    }
    syn::parse_str::<syn::Ident>(name)
        .map(|_| ())
        .map_err(|e| format!("invalid trait_name '{name}': {e}"))
}

pub fn plan_adapter(
    config: AdapterConfig,
    registry: &SchemaRegistry,
    discovered: &DiscoveredElements,
) -> Result<AdapterPlan, String> {
    validate_trait_ident(&config.trait_name)?;
    let exposed: BTreeSet<&str> = config.use_packages.iter().map(|s| s.as_str()).collect();
    let resolver = Resolver::new(discovered, &exposed);

    let mut handlers = Vec::new();
    let mut messages = Vec::new();
    let mut used_enums = BTreeMap::new();
    let mut return_mappers_seen = BTreeSet::new();
    let mut return_mappers = Vec::new();
    let mut seen_template_ids = BTreeSet::new();
    let mut seen_byte_order: Option<ByteOrder> = None;
    let mut seen_header_layout: Option<MessageHeaderLayout> = None;

    for hname in &config.handler_classes {
        let handler = discovered.handlers.get(hname).ok_or_else(|| {
            format!("handler class '{hname}' not found or has no #[sbe_message] methods")
        })?;
        handlers.push((hname.clone(), to_snake_case(hname)));

        for method in &handler.methods {
            let msg_schema = registry.lookup_message(&method.message_fqn)?;
            validate_header_fits(msg_schema)?;
            if let Some(prev) = seen_byte_order {
                if prev != msg_schema.byte_order {
                    return Err(format!(
                        "adapter '{}' cannot mix littleEndian and bigEndian SBE schemas (conflict at '{}')",
                        config.trait_name, msg_schema.fqn
                    ));
                }
            } else {
                seen_byte_order = Some(msg_schema.byte_order);
            }
            if let Some(prev_hdr) = &seen_header_layout {
                if prev_hdr != &msg_schema.header_layout {
                    return Err(format!(
                        "adapter '{}' cannot mix different SBE message header layouts (conflict at '{}')",
                        config.trait_name, msg_schema.fqn
                    ));
                }
            } else {
                seen_header_layout = Some(msg_schema.header_layout.clone());
            }
            if !seen_template_ids.insert((msg_schema.schema_id, msg_schema.id)) {
                return Err(format!(
                    "duplicate adapter mapping for schema {} template {}",
                    msg_schema.schema_id, msg_schema.id
                ));
            }
            let mut visiting = BTreeSet::new();
            let resolved_params: Vec<(ParamSpec, Option<String>)> = method
                .params
                .iter()
                .cloned()
                .map(|p| (p, None))
                .collect();
            let mut budget = 65_536usize;
            let bindings = resolver.bind_params(
                msg_schema,
                &resolved_params,
                false,
                &mut visiting,
                &mut used_enums,
                &mut budget,
            )?;

            let adapter_ret_str = config
                .return_ty_str
                .as_deref()
                .unwrap_or("()")
                .to_string();
            let handler_ret_str = method
                .return_ty_str
                .as_deref()
                .unwrap_or("()")
                .to_string();
            let needs_return_mapper = !is_same_type(&adapter_ret_str, &handler_ret_str);
            if needs_return_mapper {
                let hty = method
                    .return_ty
                    .clone()
                    .unwrap_or_else(|| syn::parse_str("()").unwrap());
                if return_mappers_seen.insert(handler_ret_str.clone()) {
                    return_mappers.push((handler_ret_str, hty));
                }
            }

            messages.push(MappedMessage {
                schema: msg_schema.clone(),
                handler_type_name: hname.clone(),
                method: method.clone(),
                bindings,
                needs_return_mapper,
            });
        }
    }

    let adapter_ret_is_unit = match config.return_ty_str.as_deref() {
        None => true,
        Some(s) => is_same_type(s, "()"),
    };
    let needs_default_result = !return_mappers.is_empty() || !adapter_ret_is_unit;
    let header_layout =
        seen_header_layout.unwrap_or_else(|| MessageHeaderLayout::standard(ByteOrder::LittleEndian));

    Ok(AdapterPlan {
        config,
        header_layout,
        handlers,
        messages,
        used_enums,
        return_mappers,
        needs_default_result,
    })
}

pub fn plan_proxy(
    config: ProxyConfig,
    registry: &SchemaRegistry,
    discovered: &DiscoveredElements,
) -> Result<ProxyPlan, String> {
    validate_trait_ident(&config.trait_name)?;
    let exposed: BTreeSet<&str> = config.use_packages.iter().map(|s| s.as_str()).collect();
    let resolver = Resolver::new(discovered, &exposed);

    let mut messages = Vec::new();
    let mut used_enums = BTreeMap::new();
    let mut seen_method_names = BTreeSet::new();

    for tname in &config.target_classes {
        let target = discovered.handlers.get(tname).ok_or_else(|| {
            format!("target class '{tname}' not found or has no #[sbe_message] methods")
        })?;
        for method in &target.methods {
            if !seen_method_names.insert(method.method_name.clone()) {
                return Err(format!(
                    "duplicate proxy method name '{}' across target_classes on '{}'",
                    method.method_name, config.trait_name
                ));
            }
            let msg_schema = registry.lookup_message(&method.message_fqn)?;
            validate_header_fits(msg_schema)?;
            let mut visiting = BTreeSet::new();
            let resolved_params: Vec<(ParamSpec, Option<String>)> = method
                .params
                .iter()
                .cloned()
                .map(|p| (p, None))
                .collect();
            let mut budget = 65_536usize;
            let bindings = resolver.bind_params(
                msg_schema,
                &resolved_params,
                true,
                &mut visiting,
                &mut used_enums,
                &mut budget,
            )?;
            let mut seen_vd = BTreeSet::new();
            ensure_no_duplicate_var_data(&bindings, &msg_schema.fqn, &mut seen_vd)?;
            messages.push(MappedMessage {
                schema: msg_schema.clone(),
                handler_type_name: tname.clone(),
                method: method.clone(),
                bindings,
                needs_return_mapper: false,
            });
        }
    }

    Ok(ProxyPlan {
        config,
        messages,
        used_enums,
    })
}

fn ensure_no_duplicate_var_data(
    bindings: &[BoundParam],
    msg_fqn: &str,
    seen: &mut BTreeSet<usize>,
) -> Result<(), String> {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::VarData {
                data_index, field, ..
            } => {
                if !seen.insert(*data_index) {
                    return Err(format!(
                        "proxy binds varData field '{}' more than once on message '{}'",
                        field.name, msg_fqn
                    ));
                }
            }
            BoundLeaf::CompositeFactory { bindings: sub, .. }
            | BoundLeaf::SelfMessageFactory { bindings: sub, .. } => {
                ensure_no_duplicate_var_data(sub, msg_fqn, seen)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_header_fits(msg: &MessageSchema) -> Result<(), String> {
    let hdr = &msg.header_layout;
    for (fname, val, kind) in [
        ("blockLength", msg.block_length as i128, hdr.block_length.kind),
        ("templateId", msg.id as i128, hdr.template_id.kind),
        ("schemaId", msg.schema_id as i128, hdr.schema_id.kind),
        ("version", msg.version as i128, hdr.version.kind),
    ] {
        if !crate::schema::fits_primitive(val, kind) {
            return Err(format!(
                "message '{}' {fname}={val} overflows custom headerType '{}' field type {:?}",
                msg.fqn, hdr.name, kind
            ));
        }
    }
    Ok(())
}

struct Resolver<'a> {
    discovered: &'a DiscoveredElements,
    exposed_packages: &'a BTreeSet<&'a str>,
}

fn find_unique_norm_indexed<'i, T>(
    items: impl Iterator<Item = &'i T>,
    name_of: impl Fn(&T) -> &str,
    target: &str,
    ctx: &str,
) -> Result<Option<(usize, &'i T)>, String> {
    let target_norm = normalize_ident(target);
    let mut found: Option<(usize, &'i T)> = None;
    for (idx, item) in items.enumerate() {
        if normalize_ident(name_of(item)) == target_norm {
            if let Some((_, prev)) = found {
                return Err(format!(
                    "ambiguous match for '{target}' in {ctx}: '{}' vs '{}'",
                    name_of(prev),
                    name_of(item)
                ));
            }
            found = Some((idx, item));
        }
    }
    Ok(found)
}

fn find_unique_norm<'i, T>(
    items: impl Iterator<Item = &'i T>,
    name_of: impl Fn(&T) -> &str,
    target: &str,
    ctx: &str,
) -> Result<Option<&'i T>, String> {
    Ok(find_unique_norm_indexed(items, name_of, target, ctx)?.map(|(_, item)| item))
}

fn has_leading_ref(ty_str: &str) -> bool {
    ty_str.trim_start().starts_with('&')
}

fn collect_msg_scope_names(msg: &MessageSchema) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for f in &msg.fields {
        out.insert(normalize_ident(&f.name));
    }
    for g in &msg.groups {
        out.insert(normalize_ident(&g.name));
    }
    for d in &msg.data_fields {
        out.insert(normalize_ident(&d.name));
    }
    out
}

fn collect_comp_scope_names(comp: &crate::schema::CompositeDef) -> BTreeSet<String> {
    comp.fields.iter().map(|f| normalize_ident(&f.name)).collect()
}

fn effective_proxy_params(
    factory: &DomainFactorySpec,
    scope_names: &BTreeSet<String>,
) -> Vec<(ParamSpec, Option<String>)> {
    let mut params: Vec<(ParamSpec, Option<String>)> =
        factory.params.iter().cloned().map(|p| (p, None)).collect();

    for acc in &factory.accessors {
        let acc_target = acc
            .sbe_path
            .as_deref()
            .unwrap_or_else(|| strip_get_prefix(&acc.method_name));
        let acc_norm = normalize_ident(acc_target);

        let mut matched_idx = None;
        for (i, (p, _)) in params.iter().enumerate() {
            let p_target = p.sbe_path.as_deref().unwrap_or(&p.name);
            if normalize_ident(p_target) == acc_norm {
                matched_idx = Some(i);
                break;
            }
        }
        if let Some(idx) = matched_idx {
            params[idx].0.ty = acc.return_ty.clone();
            params[idx].0.ty_str = acc.return_ty_str.clone();
            if acc.sbe_path.is_some() {
                params[idx].0.sbe_path = acc.sbe_path.clone();
                params[idx].0.is_self_path = acc.is_self_path;
            }
            params[idx].1 = Some(acc.method_name.clone());
        } else if acc.sbe_path.is_some()
            || acc.is_self_path
            || (scope_names.contains(&acc_norm)
                && (!matches!(factory.kind, DomainFactoryKind::StructFields)
                    || factory.params.is_empty()))
        {
            params.push((
                ParamSpec {
                    name: strip_get_prefix(&acc.method_name).to_string(),
                    ty_str: acc.return_ty_str.clone(),
                    ty: acc.return_ty.clone(),
                    sbe_path: acc.sbe_path.clone(),
                    is_self_path: acc.is_self_path,
                },
                Some(acc.method_name.clone()),
            ));
        }
    }
    params
}

fn parse_fixed_array_repr(
    ty: &Type,
    def: &PrimitiveTypeDef,
    strip_get: bool,
) -> Result<Option<FixedArrayRepr>, String> {
    let (is_ref, inner_ty) = match ty {
        Type::Reference(tr) => (true, &*tr.elem),
        other => (false, other),
    };
    let is_byte_array = matches!(def.primitive, PrimitiveKind::Uint8 | PrimitiveKind::Char);
    let prim_ident = def.primitive.rust_ident();

    if let Type::Array(ta) = inner_ty {
        let arr_len = match &ta.len {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(li),
                ..
            }) => li.base10_parse::<usize>().ok(),
            _ => None,
        };
        if let Some(n) = arr_len {
            let elem_str = normalize_type(&ta.elem);
            let matches_elem = if is_byte_array {
                is_same_type(&elem_str, "u8")
            } else {
                is_same_type(&elem_str, prim_ident)
            };
            if matches_elem {
                if n != def.length {
                    return Err(format!(
                        "fixed array length {n} does not match schema length {} on '{}'",
                        def.length, def.name
                    ));
                }
                let repr = match (is_byte_array, is_ref) {
                    (true, true) => FixedArrayRepr::ByteArrayRef(n),
                    (true, false) => FixedArrayRepr::ByteArray(n),
                    (false, true) => FixedArrayRepr::PrimArrayRef(def.primitive, n),
                    (false, false) => FixedArrayRepr::PrimArray(def.primitive, n),
                };
                return Ok(Some(repr));
            }
        }
    }
    if is_ref {
        if let Type::Slice(ts) = inner_ty {
            let elem_str = normalize_type(&ts.elem);
            if !is_byte_array && is_same_type(&elem_str, prim_ident) {
                if !strip_get {
                    return Err(format!(
                        "adapter slice parameter '&[{prim_ident}]' is unsupported for multi-byte fixed array '{}' due to alignment/endianness; use '[{prim_ident}; {}]' or 'Vec<{prim_ident}>'",
                        def.name, def.length
                    ));
                }
                return Ok(Some(FixedArrayRepr::PrimSlice(def.primitive)));
            }
        }
    } else if let Type::Path(tp) = inner_ty {
        if let Some(last) = tp.path.segments.last() {
            if last.ident == "Vec" {
                if let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                    if let Some(syn::GenericArgument::Type(elem)) = ab.args.first() {
                        if !is_byte_array && is_same_type(&normalize_type(elem), prim_ident) {
                            return Ok(Some(FixedArrayRepr::PrimVec(def.primitive)));
                        }
                    }
                }
            }
        }
    }
    Ok(None)
}

impl<'a> Resolver<'a> {
    fn new(discovered: &'a DiscoveredElements, exposed_packages: &'a BTreeSet<&'a str>) -> Self {
        Self {
            discovered,
            exposed_packages,
        }
    }

    fn is_exposed(&self, pkg: &str) -> bool {
        self.exposed_packages.contains(pkg)
    }

    fn bind_params(
        &self,
        msg: &MessageSchema,
        params: &[(ParamSpec, Option<String>)],
        strip_get: bool,
        visiting: &mut BTreeSet<(String, String)>,
        used_enums: &mut BTreeMap<String, UsedEnumEntry>,
        budget: &mut usize,
    ) -> Result<Vec<BoundParam>, String> {
        let mut out = Vec::with_capacity(params.len());
        for (p, acc_method) in params {
            if *budget == 0 {
                return Err(format!(
                    "#[domain_factory] binding resolution budget exceeded on '{}'",
                    msg.fqn
                ));
            }
            *budget -= 1;
            let leaf = self.resolve_param(msg, p, strip_get, visiting, used_enums, budget)?;
            out.push(BoundParam {
                param_name: p.name.clone(),
                param_ty: p.ty.clone(),
                param_ty_str: p.ty_str.clone(),
                accessor_method: acc_method.clone(),
                binding: leaf,
            });
        }
        Ok(out)
    }

    fn resolve_param(
        &self,
        msg: &MessageSchema,
        param: &ParamSpec,
        strip_get: bool,
        visiting: &mut BTreeSet<(String, String)>,
        used_enums: &mut BTreeMap<String, UsedEnumEntry>,
        budget: &mut usize,
    ) -> Result<BoundLeaf, String> {
        let param_ty_owned = param.param_ty_str_compat();
        let base_ty_str = strip_ref_prefix(&param_ty_owned);

        // 1. #[sbe_path(SELF)] maps an entire message through an exposed @DomainFactory
        if param.is_self_path {
            let matching: Vec<&DomainFactorySpec> = self
                .discovered
                .domain_factories
                .iter()
                .filter(|df| {
                    let ty_matches = is_same_type(&df.output_ty_str, base_ty_str)
                        || match &df.output_ty_path {
                            Some(p) => is_same_type(p, base_ty_str),
                            None => false,
                        };
                    self.is_exposed(&df.package) && df.target_sbe_type == msg.fqn && ty_matches
                })
                .collect();
            if matching.len() > 1 {
                return Err(format!(
                    "ambiguous #[domain_factory] for message '{}' and type '{}'",
                    msg.fqn, base_ty_str
                ));
            }
            if let Some(factory) = matching.first() {
                let cycle_key = (
                    factory
                        .output_ty_path
                        .clone()
                        .unwrap_or_else(|| factory.output_ty_str.clone()),
                    msg.fqn.clone(),
                );
                if !visiting.insert(cycle_key.clone()) {
                    return Err(format!(
                        "cyclic #[domain_factory] / #[sbe_path(SELF)] reference involving '{}' on '{}'",
                        factory.output_ty_str, msg.fqn
                    ));
                }
                let sub_params = if strip_get {
                    effective_proxy_params(factory, &collect_msg_scope_names(msg))
                } else {
                    factory.params.iter().cloned().map(|p| (p, None)).collect()
                };
                let sub_bindings =
                    self.bind_params(msg, &sub_params, strip_get, visiting, used_enums, budget)?;
                visiting.remove(&cycle_key);
                return Ok(BoundLeaf::SelfMessageFactory {
                    factory: (*factory).clone(),
                    bindings: sub_bindings,
                });
            }
            if strip_get {
                if let Some(fields) = self.discovered.domain_structs.get(base_ty_str) {
                    let cycle_key = (base_ty_str.to_string(), msg.fqn.clone());
                    if !visiting.insert(cycle_key.clone()) {
                        return Err(format!(
                            "cyclic #[sbe_path(SELF)] struct reference involving '{base_ty_str}' on '{}'",
                            msg.fqn
                        ));
                    }
                    let df = DomainFactorySpec {
                        package: "default".into(),
                        target_sbe_type: msg.fqn.clone(),
                        output_ty_str: base_ty_str.to_string(),
                        output_ty_path: None,
                        output_ty: syn::parse_str(base_ty_str).map_err(|e| e.to_string())?,
                        kind: DomainFactoryKind::StructFields,
                        has_self_receiver: false,
                        owner_type_path: None,
                        params: fields.clone(),
                        accessors: self
                            .discovered
                            .domain_accessors
                            .get(base_ty_str)
                            .cloned()
                            .unwrap_or_default(),
                    };
                    let sub_params = effective_proxy_params(&df, &collect_msg_scope_names(msg));
                    let sub_bindings =
                        self.bind_params(msg, &sub_params, strip_get, visiting, used_enums, budget)?;
                    visiting.remove(&cycle_key);
                    return Ok(BoundLeaf::SelfMessageFactory {
                        factory: df,
                        bindings: sub_bindings,
                    });
                }
            }
            return Ok(BoundLeaf::Unmapped {
                param_name: param.name.clone(),
                target_ty: param.ty.clone(),
            });
        }

        // Determine candidate path: explicit #[sbe_path] beats parameter name
        let raw_path = if let Some(p) = &param.sbe_path {
            p.as_str()
        } else if strip_get {
            strip_get_prefix(&param.name)
        } else {
            param.name.as_str()
        };

        // 2. Check repeating groups
        if let Some(grp) = find_unique_norm(
            msg.groups.iter(),
            |g| g.name.as_str(),
            raw_path,
            &format!("message '{}' groups", msg.fqn),
        )? {
            return Ok(BoundLeaf::RepeatingGroup {
                group_name: grp.name.clone(),
                since_version: grp.since_version,
                target_ty: param.ty.clone(),
            });
        }

        // 3. Check var-length <data> fields
        if let Some((idx, df)) = find_unique_norm_indexed(
            msg.data_fields.iter(),
            |df| df.name.as_str(),
            raw_path,
            &format!("message '{}' data fields", msg.fqn),
        )? {
            return self.bind_var_data(idx, df, msg.byte_order, param, strip_get);
        }

        // 4. Dotted composite/bitset path e.g. "someComposite.timestamp" or "someSet.myFlag"
        if let Some((head, tail)) = raw_path.split_once('.') {
            if let Some(mf) = find_unique_norm(
                msg.fields.iter(),
                |f| f.name.as_str(),
                head,
                &format!("message '{}' fields", msg.fqn),
            )? {
                return self.bind_nested_path(
                    mf.offset,
                    mf.since_version,
                    &mf.ty,
                    tail,
                    msg.byte_order,
                    param,
                    strip_get,
                    visiting,
                    used_enums,
                    budget,
                );
            }
            return Ok(BoundLeaf::Unmapped {
                param_name: param.name.clone(),
                target_ty: param.ty.clone(),
            });
        }

        // 5. Direct message field lookup
        let Some(mf) = find_unique_norm(
            msg.fields.iter(),
            |f| f.name.as_str(),
            raw_path,
            &format!("message '{}' fields", msg.fqn),
        )?
        else {
            return Ok(BoundLeaf::Unmapped {
                param_name: param.name.clone(),
                target_ty: param.ty.clone(),
            });
        };

        self.bind_type_ref(
            mf.offset,
            mf.since_version,
            mf.presence,
            mf.const_enum_value,
            &mf.ty,
            msg.byte_order,
            param,
            strip_get,
            visiting,
            used_enums,
            budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_nested_path(
        &self,
        base_offset: usize,
        since_version: u16,
        ty_ref: &TypeRef,
        tail: &str,
        byte_order: ByteOrder,
        param: &ParamSpec,
        strip_get: bool,
        visiting: &mut BTreeSet<(String, String)>,
        used_enums: &mut BTreeMap<String, UsedEnumEntry>,
        budget: &mut usize,
    ) -> Result<BoundLeaf, String> {
        if *budget == 0 {
            return Err(format!(
                "#[domain_factory] path resolution budget exceeded at '{}'",
                param.name
            ));
        }
        *budget -= 1;
        match ty_ref {
            TypeRef::Composite(comp) => {
                if let Some((head, rest)) = tail.split_once('.') {
                    if let Some(cf) = find_unique_norm(
                        comp.fields.iter(),
                        |f| f.name.as_str(),
                        head,
                        &format!("composite '{}' fields", comp.name),
                    )? {
                        return self.bind_nested_path(
                            base_offset + cf.offset,
                            since_version,
                            &cf.kind,
                            rest,
                            byte_order,
                            param,
                            strip_get,
                            visiting,
                            used_enums,
                            budget,
                        );
                    }
                } else if let Some(cf) = find_unique_norm(
                    comp.fields.iter(),
                    |f| f.name.as_str(),
                    tail,
                    &format!("composite '{}' fields", comp.name),
                )? {
                    return self.bind_type_ref(
                        base_offset + cf.offset,
                        since_version,
                        cf.presence,
                        cf.const_enum_value,
                        &cf.kind,
                        byte_order,
                        param,
                        strip_get,
                        visiting,
                        used_enums,
                        budget,
                    );
                }
                Ok(BoundLeaf::Unmapped {
                    param_name: param.name.clone(),
                    target_ty: param.ty.clone(),
                })
            }
            TypeRef::Set(set) => {
                if let Some(choice) = find_unique_norm(
                    set.choices.iter(),
                    |c| c.name.as_str(),
                    tail,
                    &format!("set '{}' choices", set.name),
                )? {
                    return Ok(BoundLeaf::BitChoice {
                        offset: base_offset,
                        since_version,
                        encoding: set.encoding,
                        byte_order,
                        bit_index: choice.bit_index,
                    });
                }
                Ok(BoundLeaf::Unmapped {
                    param_name: param.name.clone(),
                    target_ty: param.ty.clone(),
                })
            }
            _ => Ok(BoundLeaf::Unmapped {
                param_name: param.name.clone(),
                target_ty: param.ty.clone(),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_type_ref(
        &self,
        offset: usize,
        since_version: u16,
        presence: Presence,
        const_enum_value: Option<i128>,
        ty_ref: &TypeRef,
        byte_order: ByteOrder,
        param: &ParamSpec,
        strip_get: bool,
        visiting: &mut BTreeSet<(String, String)>,
        used_enums: &mut BTreeMap<String, UsedEnumEntry>,
        budget: &mut usize,
    ) -> Result<BoundLeaf, String> {
        let base_ty_str = strip_ref_prefix(&param.ty_str);
        match ty_ref {
            TypeRef::Primitive(p) => {
                let mut eff_p = p.as_ref().clone();
                if presence != Presence::Required {
                    eff_p.presence = presence;
                }
                if eff_p.length == 0 {
                    return Err(format!(
                        "zero-length primitive type '{}' cannot be bound on parameter '{}'",
                        eff_p.name, param.name
                    ));
                }
                if eff_p.length > 1 {
                    return self.bind_fixed_array(
                        offset,
                        since_version,
                        &eff_p,
                        byte_order,
                        param,
                        strip_get,
                    );
                }
                self.bind_scalar_primitive(
                    offset,
                    since_version,
                    eff_p,
                    byte_order,
                    base_ty_str,
                    param,
                    strip_get,
                    false,
                )
            }
            TypeRef::Enum(edef) => {
                let espec_opt = if let Some(spec) = self.discovered.enums_by_path.get(base_ty_str) {
                    Some(spec)
                } else {
                    let enum_name = base_ty_str.rsplit("::").next().unwrap_or(base_ty_str);
                    if self.discovered.ambiguous_enum_names.contains(enum_name) {
                        return Err(format!(
                            "ambiguous Rust enum name '{enum_name}' (multiple definitions discovered); qualify with module path"
                        ));
                    }
                    self.discovered.enums.get(enum_name)
                };
                if let Some(espec) = espec_opt {
                    if !espec.invalid_variants.is_empty() {
                        return Err(format!(
                            "enum '{}' has unsupported struct/multi-field variant(s): {}",
                            espec.enum_name,
                            espec.invalid_variants.join(", ")
                        ));
                    }
                    let expected_prim = edef.encoding.rust_ident();
                    let mut seen_case_targets = BTreeSet::new();
                    // Verify every mapped unit variant matches a unique validValue & fallback 1-tuple matches encoding
                    for (var_name, explicit, has_fields) in &espec.variants {
                        if *has_fields {
                            if let Some(Some(payload_ty)) = espec.variant_payload_tys.get(var_name) {
                                if !is_same_type(payload_ty, expected_prim) {
                                    return Err(format!(
                                        "enum fallback variant '{}::{var_name}({payload_ty})' does not match SBE encoding '{expected_prim}'",
                                        espec.enum_name
                                    ));
                                }
                            }
                            continue;
                        }
                        if explicit.is_none() && var_name.eq_ignore_ascii_case("NullVal") {
                            continue;
                        }
                        let target_case = explicit.as_deref().unwrap_or(var_name.as_str());
                        let matched_case = find_unique_norm(
                            edef.cases.iter(),
                            |c| c.name.as_str(),
                            target_case,
                            &format!("enum '{}' validValues", edef.name),
                        )?;
                        let Some(cdef) = matched_case else {
                            return Err(format!(
                                "enum variant '{}::{var_name}' (mapped to '{target_case}') does not match any validValue in SBE enum '{}'",
                                espec.enum_name, edef.name
                            ));
                        };
                        if !seen_case_targets.insert(normalize_ident(&cdef.name)) {
                            return Err(format!(
                                "duplicate Rust enum variant mapping to SBE validValue '{}' on '{}'",
                                cdef.name, espec.enum_name
                            ));
                        }
                    }
                    let enum_ty: Type = if !espec.type_path.is_empty()
                        && self.discovered.enums_by_path.contains_key(&espec.type_path)
                    {
                        syn::parse_str(&espec.type_path).map_err(|e| e.to_string())?
                    } else {
                        syn::parse_str(base_ty_str).map_err(|e| e.to_string())?
                    };
                    let enum_key = if !espec.type_path.is_empty() {
                        espec.type_path.clone()
                    } else {
                        espec.enum_name.clone()
                    };
                    if let Some((prev_edef, _, _, _)) = used_enums.get(&enum_key) {
                        if prev_edef.name != edef.name
                            || prev_edef.encoding != edef.encoding
                            || prev_edef.null_value != edef.null_value
                        {
                            return Err(format!(
                                "Rust enum '{}' is bound to incompatible SBE enums '{}' and '{}'",
                                enum_key, prev_edef.name, edef.name
                            ));
                        }
                    } else {
                        used_enums.insert(
                            enum_key,
                            (edef.as_ref().clone(), espec.clone(), byte_order, enum_ty.clone()),
                        );
                    }
                    return Ok(BoundLeaf::EnumField {
                        offset,
                        since_version,
                        const_enum_value,
                        enum_def: edef.as_ref().clone(),
                        enum_spec: espec.clone(),
                        byte_order,
                        enum_ty,
                    });
                }
                Ok(BoundLeaf::Unmapped {
                    param_name: param.name.clone(),
                    target_ty: param.ty.clone(),
                })
            }
            TypeRef::Composite(comp) => {
                let qualified_comp = format!("{}.{}", comp.package, comp.name);
                let matching: Vec<&DomainFactorySpec> = self
                    .discovered
                    .domain_factories
                    .iter()
                    .filter(|df| {
                        let ty_matches = is_same_type(&df.output_ty_str, base_ty_str)
                            || match &df.output_ty_path {
                                Some(p) => is_same_type(p, base_ty_str),
                                None => false,
                            };
                        self.is_exposed(&df.package)
                            && (df.target_sbe_type == qualified_comp
                                || df.target_sbe_type == comp.name)
                            && ty_matches
                    })
                    .collect();
                if matching.len() > 1 {
                    return Err(format!(
                        "ambiguous #[domain_factory] for composite '{}' and type '{}'",
                        comp.name, base_ty_str
                    ));
                }
                if let Some(factory) = matching.first() {
                    let cycle_key = (
                        factory
                            .output_ty_path
                            .clone()
                            .unwrap_or_else(|| factory.output_ty_str.clone()),
                        qualified_comp.clone(),
                    );
                    if !visiting.insert(cycle_key.clone()) {
                        return Err(format!(
                            "cyclic #[domain_factory] reference for composite '{}' and type '{}'",
                            comp.name, factory.output_ty_str
                        ));
                    }
                    let comp_params = if strip_get {
                        effective_proxy_params(factory, &collect_comp_scope_names(comp))
                    } else {
                        factory.params.iter().cloned().map(|p| (p, None)).collect()
                    };
                    let mut sub_bindings = Vec::with_capacity(comp_params.len());
                    for (cp, acc_method) in &comp_params {
                        let tail = cp
                            .sbe_path
                            .as_deref()
                            .unwrap_or_else(|| {
                                if strip_get {
                                    strip_get_prefix(&cp.name)
                                } else {
                                    cp.name.as_str()
                                }
                            });
                        let b = self.bind_nested_path(
                            offset,
                            since_version,
                            ty_ref,
                            tail,
                            byte_order,
                            cp,
                            strip_get,
                            visiting,
                            used_enums,
                            budget,
                        )?;
                        sub_bindings.push(BoundParam {
                            param_name: cp.name.clone(),
                            param_ty: cp.ty.clone(),
                            param_ty_str: cp.ty_str.clone(),
                            accessor_method: acc_method.clone(),
                            binding: b,
                        });
                    }
                    visiting.remove(&cycle_key);
                    return Ok(BoundLeaf::CompositeFactory {
                        base_offset: offset,
                        since_version,
                        factory: (*factory).clone(),
                        bindings: sub_bindings,
                    });
                }
                Ok(BoundLeaf::Unmapped {
                    param_name: param.name.clone(),
                    target_ty: param.ty.clone(),
                })
            }
            TypeRef::Set(set) => {
                let def = PrimitiveTypeDef {
                    name: set.name.clone(),
                    primitive: set.encoding,
                    length: 1,
                    presence,
                    const_value: None,
                    character_encoding: None,
                    min_value: None,
                    max_value: None,
                    null_value: None,
                };
                self.bind_scalar_primitive(
                    offset,
                    since_version,
                    def,
                    byte_order,
                    base_ty_str,
                    param,
                    strip_get,
                    true,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_scalar_primitive(
        &self,
        offset: usize,
        since_version: u16,
        def: PrimitiveTypeDef,
        byte_order: ByteOrder,
        base_ty_str: &str,
        param: &ParamSpec,
        strip_get: bool,
        is_bitset: bool,
    ) -> Result<BoundLeaf, String> {
        let default_ty_str = def.primitive.rust_ident();
        let default_ty: Type = syn::parse_str(default_ty_str).unwrap();
        // Identity conversion wins over @ValueConverter when both apply.
        let converter = if is_same_type(base_ty_str, default_ty_str) {
            None
        } else if let Some(conv) =
            self.find_unique_converter(default_ty_str, &param.ty_str, strip_get)?
        {
            Some(conv)
        } else {
            return Ok(BoundLeaf::Unmapped {
                param_name: param.name.clone(),
                target_ty: param.ty.clone(),
            });
        };
        Ok(BoundLeaf::PrimitiveBlock {
            offset,
            since_version,
            def,
            byte_order,
            converter,
            expected_ty: default_ty,
            is_bitset,
        })
    }

    fn bind_fixed_array(
        &self,
        offset: usize,
        since_version: u16,
        def: &PrimitiveTypeDef,
        byte_order: ByteOrder,
        param: &ParamSpec,
        strip_get: bool,
    ) -> Result<BoundLeaf, String> {
        let base_ty = strip_ref_prefix(&param.ty_str);
        let is_char_text = def.is_char_text();
        let const_bytes = def.constant_padded_bytes()?;

        if let Some(repr) = parse_fixed_array_repr(&param.ty, def, strip_get)? {
            let (as_owned_vec, elem_ty_str) = match &repr {
                FixedArrayRepr::ByteArray(_) | FixedArrayRepr::ByteArrayRef(_) => (false, "&[u8]"),
                FixedArrayRepr::PrimVec(k) => (true, k.rust_ident()),
                FixedArrayRepr::PrimArray(k, _)
                | FixedArrayRepr::PrimArrayRef(k, _)
                | FixedArrayRepr::PrimSlice(k) => (false, k.rust_ident()),
                _ => (false, "&[u8]"),
            };
            let expected_ty: Type = syn::parse_str(elem_ty_str).unwrap();
            return Ok(BoundLeaf::FixedArray {
                offset,
                since_version,
                def: def.clone(),
                byte_order,
                repr,
                const_bytes,
                as_string: false,
                as_owned_string: false,
                as_owned_vec,
                view_factory: None,
                converter: None,
                expected_ty,
            });
        }

        let expected_ty_str = if is_char_text { "&str" } else { "&[u8]" };
        let expected_ty: Type = syn::parse_str(expected_ty_str).unwrap();

        // Identity representations
        if is_char_text
            && (is_same_type(&param.ty_str, "&str")
                || is_same_type(base_ty, "str")
                || is_same_type(base_ty, "String"))
        {
            let as_owned = is_same_type(base_ty, "String");
            return Ok(BoundLeaf::FixedArray {
                offset,
                since_version,
                def: def.clone(),
                byte_order,
                repr: if as_owned {
                    FixedArrayRepr::OwnedString
                } else {
                    FixedArrayRepr::StrSlice
                },
                const_bytes,
                as_string: true,
                as_owned_string: as_owned,
                as_owned_vec: false,
                view_factory: None,
                converter: None,
                expected_ty,
            });
        }
        if (def.primitive == PrimitiveKind::Char || def.primitive == PrimitiveKind::Uint8)
            && (is_same_type(&param.ty_str, "&[u8]")
                || is_same_type(base_ty, "[u8]")
                || is_same_type(base_ty, "Vec<u8>"))
        {
            let as_owned = is_same_type(base_ty, "Vec<u8>");
            return Ok(BoundLeaf::FixedArray {
                offset,
                since_version,
                def: def.clone(),
                byte_order,
                repr: if as_owned {
                    FixedArrayRepr::OwnedBytes
                } else {
                    FixedArrayRepr::ByteSlice
                },
                const_bytes,
                as_string: false,
                as_owned_string: false,
                as_owned_vec: as_owned,
                view_factory: None,
                converter: None,
                expected_ty,
            });
        }

        if def.primitive == PrimitiveKind::Char || def.primitive == PrimitiveKind::Uint8 {
            // @DataViewFactory matching param type & charset
            if let Some(vf) =
                self.find_unique_data_view(base_ty, def.character_encoding.as_deref())?
            {
                return Ok(BoundLeaf::FixedArray {
                    offset,
                    since_version,
                    def: def.clone(),
                    byte_order,
                    repr: if is_char_text {
                        FixedArrayRepr::StrSlice
                    } else {
                        FixedArrayRepr::ByteSlice
                    },
                    const_bytes,
                    as_string: is_char_text,
                    as_owned_string: false,
                    as_owned_vec: false,
                    view_factory: Some(vf),
                    converter: None,
                    expected_ty,
                });
            }

            // @ValueConverter fallback
            if let Some(conv) =
                self.find_unique_converter(expected_ty_str, &param.ty_str, strip_get)?
            {
                return Ok(BoundLeaf::FixedArray {
                    offset,
                    since_version,
                    def: def.clone(),
                    byte_order,
                    repr: if is_char_text {
                        FixedArrayRepr::StrSlice
                    } else {
                        FixedArrayRepr::ByteSlice
                    },
                    const_bytes,
                    as_string: is_char_text,
                    as_owned_string: false,
                    as_owned_vec: false,
                    view_factory: None,
                    converter: Some(conv),
                    expected_ty,
                });
            }
        }

        Ok(BoundLeaf::Unmapped {
            param_name: param.name.clone(),
            target_ty: param.ty.clone(),
        })
    }

    fn bind_var_data(
        &self,
        data_index: usize,
        field: &DataField,
        byte_order: ByteOrder,
        param: &ParamSpec,
        strip_get: bool,
    ) -> Result<BoundLeaf, String> {
        let base_ty = strip_ref_prefix(&param.ty_str);
        let is_text = field.is_text();
        let expected_ty_str = if is_text { "&str" } else { "&[u8]" };
        let expected_ty: Type = syn::parse_str(expected_ty_str).unwrap();

        if is_text && (is_same_type(&param.ty_str, "&str") || is_same_type(base_ty, "str") || is_same_type(base_ty, "String")) {
            return Ok(BoundLeaf::VarData {
                data_index,
                field: field.clone(),
                byte_order,
                as_owned_string: is_same_type(base_ty, "String"),
                as_bytes: false,
                as_owned_vec: false,
                view_factory: None,
                converter: None,
                expected_ty,
            });
        }
        if is_same_type(&param.ty_str, "&[u8]") || is_same_type(base_ty, "[u8]") || is_same_type(base_ty, "Vec<u8>") {
            return Ok(BoundLeaf::VarData {
                data_index,
                field: field.clone(),
                byte_order,
                as_owned_string: false,
                as_bytes: true,
                as_owned_vec: is_same_type(base_ty, "Vec<u8>"),
                view_factory: None,
                converter: None,
                expected_ty,
            });
        }

        if let Some(vf) =
            self.find_unique_data_view(base_ty, field.character_encoding.as_deref())?
        {
            return Ok(BoundLeaf::VarData {
                data_index,
                field: field.clone(),
                byte_order,
                as_owned_string: false,
                as_bytes: !is_text,
                as_owned_vec: false,
                view_factory: Some(vf),
                converter: None,
                expected_ty,
            });
        }

        if let Some(conv) = self.find_unique_converter(expected_ty_str, &param.ty_str, strip_get)? {
            return Ok(BoundLeaf::VarData {
                data_index,
                field: field.clone(),
                byte_order,
                as_owned_string: false,
                as_bytes: !is_text,
                as_owned_vec: false,
                view_factory: None,
                converter: Some(conv),
                expected_ty,
            });
        }

        Ok(BoundLeaf::Unmapped {
            param_name: param.name.clone(),
            target_ty: param.ty.clone(),
        })
    }

    fn find_unique_converter(
        &self,
        sbe_default_ty: &str,
        domain_ty: &str,
        reverse_for_proxy: bool,
    ) -> Result<Option<ConverterCall>, String> {
        let sbe_base = strip_ref_prefix(sbe_default_ty);
        let domain_base = strip_ref_prefix(domain_ty);
        let matches: Vec<&ValueConverterSpec> = self
            .discovered
            .value_converters
            .iter()
            .filter(|vc| {
                if !self.is_exposed(&vc.package) {
                    return false;
                }
                if !reverse_for_proxy {
                    let in_ok = is_same_type(strip_ref_prefix(&vc.input_ty_str), sbe_base)
                        && (!has_leading_ref(sbe_default_ty) || has_leading_ref(&vc.input_ty_str));
                    let out_ok = is_same_type(strip_ref_prefix(&vc.output_ty_str), domain_base)
                        && (!has_leading_ref(&vc.output_ty_str)
                            || has_leading_ref(domain_ty)
                            || (!is_same_type(domain_base, "str") && !is_same_type(domain_base, "[u8]")));
                    in_ok && out_ok
                } else {
                    let in_ok = is_same_type(strip_ref_prefix(&vc.input_ty_str), domain_base)
                        && (!is_same_type(domain_base, "str") && !is_same_type(domain_base, "[u8]")
                            || has_leading_ref(&vc.input_ty_str));
                    let out_base = strip_ref_prefix(&vc.output_ty_str);
                    let out_ok = (is_same_type(out_base, sbe_base)
                        && (!has_leading_ref(sbe_default_ty) || has_leading_ref(&vc.output_ty_str)))
                        || (is_same_type(sbe_base, "str") && is_same_type(out_base, "String"))
                        || (is_same_type(sbe_base, "[u8]") && is_same_type(out_base, "Vec<u8>"));
                    in_ok && out_ok
                }
            })
            .collect();
        if matches.len() > 1 {
            let paths: Vec<&str> = matches.iter().map(|m| m.fn_path.as_str()).collect();
            return Err(format!(
                "ambiguous #[value_converter] converting between '{sbe_default_ty}' and '{domain_ty}': {}",
                paths.join(", ")
            ));
        }
        Ok(matches.into_iter().next().map(|vc| ConverterCall {
            fn_path: vc.fn_path.clone(),
            has_self_receiver: vc.has_self_receiver,
            owner_type_path: vc.owner_type_path.clone(),
            takes_ref: has_leading_ref(&vc.input_ty_str),
            returns_ref: has_leading_ref(&vc.output_ty_str),
        }))
    }

    fn find_unique_data_view(
        &self,
        view_ty_base: &str,
        field_charset: Option<&str>,
    ) -> Result<Option<DataViewFactorySpec>, String> {
        let matches: Vec<&DataViewFactorySpec> = self
            .discovered
            .data_view_factories
            .iter()
            .filter(|vf| {
                if !self.is_exposed(&vf.package) {
                    return false;
                }
                if !is_same_type(strip_ref_prefix(&vf.view_ty_str), view_ty_base) {
                    return false;
                }
                match &vf.charset {
                    Some(req) => match field_charset {
                        Some(fc) => fc.eq_ignore_ascii_case(req),
                        None => false,
                    },
                    None => true,
                }
            })
            .collect();
        if matches.len() > 1 {
            let paths: Vec<&str> = matches.iter().map(|m| m.fn_path.as_str()).collect();
            return Err(format!(
                "ambiguous #[data_view_factory] for view type '{view_ty_base}': {}",
                paths.join(", ")
            ));
        }
        Ok(matches.into_iter().next().cloned())
    }
}

trait ParamCompat {
    fn param_ty_str_compat(&self) -> String;
}

impl ParamCompat for ParamSpec {
    fn param_ty_str_compat(&self) -> String {
        normalize_type(&self.ty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{HandlerOrTargetSpec, MessageMethodSpec};
    use crate::schema::parse_schema_xml;

    fn make_reg(xmls: &[&str]) -> SchemaRegistry {
        let mut messages = BTreeMap::new();
        for xml in xmls {
            parse_schema_xml(xml, &mut messages).unwrap();
        }
        SchemaRegistry {
            messages,
            watched_files: Vec::new(),
        }
    }

    #[test]
    fn raw_prefix_and_identifier_helpers() {
        assert_eq!(strip_raw_prefix("r#type"), "type");
        assert_eq!(strip_raw_prefix("order"), "order");
        assert_eq!(normalize_ident("r#type"), "type");
        assert_eq!(strip_get_prefix("r#get_type"), "type");
        assert_eq!(strip_get_prefix("r#getOrderId"), "OrderId");
        assert_eq!(to_snake_case("r#type"), "type");
        assert_eq!(to_snake_case("foo::bar-baz"), "foo__bar_baz");
    }

    #[test]
    fn converter_matching_strips_ref_on_str_and_bytes() {
        let reg = make_reg(&[r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1">
          <types>
            <type name="Code6" primitiveType="char" length="6" characterEncoding="US-ASCII"/>
            <composite name="varBytes">
              <type name="length" primitiveType="uint16"/>
              <type name="varData" primitiveType="uint8" length="0" characterEncoding="null"/>
            </composite>
          </types>
          <sbe:message name="M" id="1">
            <field name="code" id="1" type="Code6"/>
            <data name="blob" id="2" type="varBytes"/>
          </sbe:message>
        </sbe:messageSchema>"#]);

        let mut discovered = DiscoveredElements::default();
        discovered.value_converters.extend([
            ValueConverterSpec {
                package: "conv".into(),
                fn_path: "conv::to_sym".into(),
                has_self_receiver: false,
                owner_type_path: None,
                input_ty_str: "& str".into(),
                input_ty: syn::parse_str("&str").unwrap(),
                output_ty_str: "Sym".into(),
                output_ty: syn::parse_str("Sym").unwrap(),
            },
            ValueConverterSpec {
                package: "conv".into(),
                fn_path: "conv::from_sym".into(),
                has_self_receiver: false,
                owner_type_path: None,
                input_ty_str: "& Sym".into(),
                input_ty: syn::parse_str("&Sym").unwrap(),
                output_ty_str: "& str".into(),
                output_ty: syn::parse_str("&str").unwrap(),
            },
            ValueConverterSpec {
                package: "conv".into(),
                fn_path: "conv::to_blob".into(),
                has_self_receiver: false,
                owner_type_path: None,
                input_ty_str: "& [u8]".into(),
                input_ty: syn::parse_str("&[u8]").unwrap(),
                output_ty_str: "Blob".into(),
                output_ty: syn::parse_str("Blob").unwrap(),
            },
            ValueConverterSpec {
                package: "conv".into(),
                fn_path: "conv::from_blob".into(),
                has_self_receiver: false,
                owner_type_path: None,
                input_ty_str: "& Blob".into(),
                input_ty: syn::parse_str("&Blob").unwrap(),
                output_ty_str: "& [u8]".into(),
                output_ty: syn::parse_str("&[u8]").unwrap(),
            },
        ]);
        discovered.handlers.insert(
            "H".into(),
            HandlerOrTargetSpec {
                package: "h".into(),
                type_name: "H".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "p.M".into(),
                    method_name: "on_m".into(),
                    params: vec![
                        ParamSpec {
                            name: "code".into(),
                            ty_str: "Sym".into(),
                            ty: syn::parse_str("Sym").unwrap(),
                            sbe_path: None,
                            is_self_path: false,
                        },
                        ParamSpec {
                            name: "blob".into(),
                            ty_str: "Blob".into(),
                            ty: syn::parse_str("Blob").unwrap(),
                            sbe_path: None,
                            is_self_path: false,
                        },
                    ],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );

        let a_plan = plan_adapter(
            AdapterConfig {
                trait_name: "MAdapter".into(),
                handler_classes: vec!["H".into()],
                return_ty_str: None,
                return_ty: None,
                use_packages: vec!["conv".into()],
                check_field_values_are_in_range: true,
                prevent_buffer_overruns: true,
                resources_dir: ".".into(),
                manifest_file: "m.txt".into(),
                scan_paths: vec![],
            },
            &reg,
            &discovered,
        )
        .unwrap();
        assert!(matches!(
            &a_plan.messages[0].bindings[0].binding,
            BoundLeaf::FixedArray { converter: Some(c), .. } if c.fn_path == "conv::to_sym"
        ));
        assert!(matches!(
            &a_plan.messages[0].bindings[1].binding,
            BoundLeaf::VarData { converter: Some(c), .. } if c.fn_path == "conv::to_blob"
        ));

        let p_plan = plan_proxy(
            ProxyConfig {
                trait_name: "MProxy".into(),
                target_classes: vec!["H".into()],
                offer_strategy: OfferStrategy::Offer,
                use_packages: vec!["conv".into()],
                check_field_values_are_in_range: true,
                prevent_buffer_overruns: true,
                resources_dir: ".".into(),
                manifest_file: "m.txt".into(),
                scan_paths: vec![],
            },
            &reg,
            &discovered,
        )
        .unwrap();
        assert!(matches!(
            &p_plan.messages[0].bindings[0].binding,
            BoundLeaf::FixedArray { converter: Some(c), .. } if c.fn_path == "conv::from_sym"
        ));
        assert!(matches!(
            &p_plan.messages[0].bindings[1].binding,
            BoundLeaf::VarData { converter: Some(c), .. } if c.fn_path == "conv::from_blob"
        ));
    }

    #[test]
    fn rejects_mixed_endianness_and_invalid_trait_names() {
        let reg = make_reg(&[
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="le" id="1" byteOrder="littleEndian"><sbe:message name="A" id="1"/></sbe:messageSchema>"#,
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="be" id="2" byteOrder="bigEndian"><sbe:message name="B" id="2"/></sbe:messageSchema>"#,
        ]);
        let mut discovered = DiscoveredElements::default();
        discovered.handlers.insert(
            "Mixed".into(),
            HandlerOrTargetSpec {
                package: "h".into(),
                type_name: "Mixed".into(),
                methods: vec![
                    MessageMethodSpec {
                        message_fqn: "le.A".into(),
                        method_name: "on_a".into(),
                        params: vec![],
                        return_ty_str: None,
                        return_ty: None,
                    },
                    MessageMethodSpec {
                        message_fqn: "be.B".into(),
                        method_name: "on_b".into(),
                        params: vec![],
                        return_ty_str: None,
                        return_ty: None,
                    },
                ],
            },
        );
        let mixed_err = plan_adapter(
            AdapterConfig {
                trait_name: "ValidTrait".into(),
                handler_classes: vec!["Mixed".into()],
                return_ty_str: None,
                return_ty: None,
                use_packages: vec![],
                check_field_values_are_in_range: true,
                prevent_buffer_overruns: true,
                resources_dir: ".".into(),
                manifest_file: "m.txt".into(),
                scan_paths: vec![],
            },
            &reg,
            &discovered,
        )
        .unwrap_err();
        assert!(mixed_err.contains("mix"), "mixed_err={mixed_err}");

        for bad in ["Self", "self", "super", "crate", "_", "123Bad", "Foo::Bar"] {
            let a_err = plan_adapter(
                AdapterConfig {
                    trait_name: bad.into(),
                    handler_classes: vec![],
                    return_ty_str: None,
                    return_ty: None,
                    use_packages: vec![],
                    check_field_values_are_in_range: true,
                    prevent_buffer_overruns: true,
                    resources_dir: ".".into(),
                    manifest_file: "m.txt".into(),
                    scan_paths: vec![],
                },
                &reg,
                &discovered,
            )
            .unwrap_err();
            assert!(a_err.contains("trait_name"), "bad={bad} err={a_err}");

            let p_err = plan_proxy(
                ProxyConfig {
                    trait_name: bad.into(),
                    target_classes: vec![],
                    offer_strategy: OfferStrategy::Offer,
                    use_packages: vec![],
                    check_field_values_are_in_range: true,
                    prevent_buffer_overruns: true,
                    resources_dir: ".".into(),
                    manifest_file: "m.txt".into(),
                    scan_paths: vec![],
                },
                &reg,
                &discovered,
            )
            .unwrap_err();
            assert!(p_err.contains("trait_name"), "bad={bad} err={p_err}");
        }
    }

    #[test]
    fn rejects_zero_length_non_var_data_composite_field() {
        let reg = make_reg(&[r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1">
          <types>
            <composite name="BadComp">
              <type name="z" primitiveType="uint8" length="0"/>
            </composite>
          </types>
          <sbe:message name="M" id="1">
            <field name="meta" id="1" type="BadComp"/>
          </sbe:message>
        </sbe:messageSchema>"#]);
        let mut discovered = DiscoveredElements::default();
        discovered.handlers.insert(
            "H".into(),
            HandlerOrTargetSpec {
                package: "h".into(),
                type_name: "H".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "p.M".into(),
                    method_name: "on_m".into(),
                    params: vec![ParamSpec {
                        name: "z".into(),
                        ty_str: "u8".into(),
                        ty: syn::parse_str("u8").unwrap(),
                        sbe_path: Some("meta.z".into()),
                        is_self_path: false,
                    }],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );
        let err = plan_adapter(
            AdapterConfig {
                trait_name: "BadCompAdapter".into(),
                handler_classes: vec!["H".into()],
                return_ty_str: None,
                return_ty: None,
                use_packages: vec![],
                check_field_values_are_in_range: true,
                prevent_buffer_overruns: true,
                resources_dir: ".".into(),
                manifest_file: "m.txt".into(),
                scan_paths: vec![],
            },
            &reg,
            &discovered,
        )
        .unwrap_err();
        assert!(err.contains("zero-length primitive type"), "err={err}");
    }

    #[test]
    fn mapper_accessors_multibyte_arrays_cycles_sets_ambiguity_and_coercion() {
        let xml = r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="pkgA" id="1" version="2" byteOrder="bigEndian">
          <types>
            <type name="U16Arr3" primitiveType="uint16" length="3" minValue="1" maxValue="500"/>
            <type name="ConstCode" primitiveType="char" length="4" presence="constant">ABCD</type>
            <enum name="Side" encodingType="uint8">
              <validValue name="BUY">1</validValue>
            </enum>
            <set name="Flags" encodingType="uint8">
              <choice name="a">0</choice>
            </set>
            <composite name="Leg">
              <type name="px" primitiveType="int64"/>
            </composite>
          </types>
          <sbe:message name="Tick" id="1">
            <field name="arr" id="1" type="U16Arr3"/>
            <field name="code" id="2" type="ConstCode"/>
            <field name="side" id="3" type="Side" presence="constant" valueRef="Side.BUY"/>
            <field name="flags" id="4" type="Flags"/>
            <field name="leg" id="5" type="Leg"/>
          </sbe:message>
          <sbe:message name="LoopA" id="2">
            <field name="x" id="1" type="uint32"/>
          </sbe:message>
        </sbe:messageSchema>"#;
        let reg = make_reg(&[xml]);

        let mut d = DiscoveredElements::default();
        d.enums.insert(
            "Side".into(),
            EnumMappingSpec {
                package: "dom".into(),
                enum_name: "Side".into(),
                type_path: "Side".into(),
                variants: vec![("Buy".into(), None, false)],
                variant_payload_tys: BTreeMap::new(),
                invalid_variants: Vec::new(),
            },
        );
        // Proxy DomainFactory with constructor param `x` and accessor `#[sbe_path("arr")] fn get_arr_slice(&self) -> &[u16]`
        d.domain_factories.push(DomainFactorySpec {
            package: "dom".into(),
            target_sbe_type: "pkgA.Tick".into(),
            output_ty_str: "TickDomain".into(),
            output_ty_path: None,
            output_ty: syn::parse_str("TickDomain").unwrap(),
            kind: DomainFactoryKind::AssociatedFunction {
                type_path: "TickDomain".into(),
                fn_name: "new".into(),
            },
            has_self_receiver: false,
            owner_type_path: None,
            params: vec![ParamSpec {
                name: "x".into(),
                ty_str: "Vec<u16>".into(),
                ty: syn::parse_str("Vec<u16>").unwrap(),
                sbe_path: Some("arr".into()),
                is_self_path: false,
            }],
            accessors: vec![
                crate::discovery::AccessorSpec {
                    method_name: "get_arr_slice".into(),
                    return_ty_str: "[u16;3]".into(),
                    return_ty: syn::parse_str("[u16; 3]").unwrap(),
                    sbe_path: Some("arr".into()),
                    is_self_path: false,
                },
                crate::discovery::AccessorSpec {
                    method_name: "get_flags".into(),
                    return_ty_str: "u8".into(),
                    return_ty: syn::parse_str("u8").unwrap(),
                    sbe_path: Some("flags".into()),
                    is_self_path: false,
                },
                crate::discovery::AccessorSpec {
                    method_name: "unrelated_helper".into(),
                    return_ty_str: "&str".into(),
                    return_ty: syn::parse_str("&str").unwrap(),
                    sbe_path: None,
                    is_self_path: false,
                },
            ],
        });
        d.handlers.insert(
            "TickProxy".into(),
            HandlerOrTargetSpec {
                package: "dom".into(),
                type_name: "TickProxy".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "pkgA.Tick".into(),
                    method_name: "send_tick".into(),
                    params: vec![ParamSpec {
                        name: "tick".into(),
                        ty_str: "&TickDomain".into(),
                        ty: syn::parse_str("&TickDomain").unwrap(),
                        sbe_path: None,
                        is_self_path: true,
                    }],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );
        let proxy_plan = plan_proxy(
            ProxyConfig {
                trait_name: "TickProxyBase".into(),
                target_classes: vec!["TickProxy".into()],
                offer_strategy: OfferStrategy::Offer,
                use_packages: vec!["dom".into()],
                check_field_values_are_in_range: true,
                prevent_buffer_overruns: true,
                resources_dir: ".".into(),
                manifest_file: "m.txt".into(),
                scan_paths: vec![],
            },
            &reg,
            &d,
        )
        .unwrap();
        let BoundLeaf::SelfMessageFactory { bindings, .. } = &proxy_plan.messages[0].bindings[0].binding else {
            panic!("expected SelfMessageFactory");
        };
        assert_eq!(bindings.len(), 2); // unrelated_helper was ignored, get_arr_slice & get_flags bound!
        assert_eq!(bindings[0].accessor_method.as_deref(), Some("get_arr_slice"));
        assert!(matches!(
            &bindings[0].binding,
            BoundLeaf::FixedArray {
                repr: FixedArrayRepr::PrimArray(PrimitiveKind::Uint16, 3),
                ..
            }
        ));
        assert!(matches!(
            &bindings[1].binding,
            BoundLeaf::PrimitiveBlock { is_bitset: true, .. }
        ));

        // Adapter `&[u16]` slice rejected with clear error due to alignment/endianness
        d.handlers.insert(
            "BadSliceHandler".into(),
            HandlerOrTargetSpec {
                package: "dom".into(),
                type_name: "BadSliceHandler".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "pkgA.Tick".into(),
                    method_name: "on_tick".into(),
                    params: vec![ParamSpec {
                        name: "arr".into(),
                        ty_str: "&[u16]".into(),
                        ty: syn::parse_str("&[u16]").unwrap(),
                        sbe_path: None,
                        is_self_path: false,
                    }],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );
        let slice_err = plan_adapter(
            AdapterConfig {
                trait_name: "BadSliceAdapter".into(),
                handler_classes: vec!["BadSliceHandler".into()],
                return_ty_str: None,
                return_ty: None,
                use_packages: vec!["dom".into()],
                check_field_values_are_in_range: true,
                prevent_buffer_overruns: true,
                resources_dir: ".".into(),
                manifest_file: "m.txt".into(),
                scan_paths: vec![],
            },
            &reg,
            &d,
        )
        .unwrap_err();
        assert!(slice_err.contains("alignment/endianness"), "err={slice_err}");

        // Mutual SELF cycle rejected cleanly without stack overflow
        let mut cyc = DiscoveredElements::default();
        cyc.domain_factories.extend([
            DomainFactorySpec {
                package: "dom".into(),
                target_sbe_type: "pkgA.LoopA".into(),
                output_ty_str: "NodeA".into(),
                output_ty_path: Some("crate::NodeA".into()),
                output_ty: syn::parse_str("NodeA").unwrap(),
                kind: DomainFactoryKind::StructFields,
                has_self_receiver: false,
                owner_type_path: None,
                params: vec![ParamSpec {
                    name: "b".into(),
                    ty_str: "NodeB".into(),
                    ty: syn::parse_str("NodeB").unwrap(),
                    sbe_path: None,
                    is_self_path: true,
                }],
                accessors: vec![],
            },
            DomainFactorySpec {
                package: "dom".into(),
                target_sbe_type: "pkgA.LoopA".into(),
                output_ty_str: "NodeB".into(),
                output_ty_path: Some("crate::NodeB".into()),
                output_ty: syn::parse_str("NodeB").unwrap(),
                kind: DomainFactoryKind::StructFields,
                has_self_receiver: false,
                owner_type_path: None,
                params: vec![ParamSpec {
                    name: "a".into(),
                    ty_str: "NodeA".into(),
                    ty: syn::parse_str("NodeA").unwrap(),
                    sbe_path: None,
                    is_self_path: true,
                }],
                accessors: vec![],
            },
        ]);
        cyc.handlers.insert(
            "CycleH".into(),
            HandlerOrTargetSpec {
                package: "dom".into(),
                type_name: "CycleH".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "pkgA.LoopA".into(),
                    method_name: "on_loop".into(),
                    params: vec![ParamSpec {
                        name: "a".into(),
                        ty_str: "NodeA".into(),
                        ty: syn::parse_str("NodeA").unwrap(),
                        sbe_path: None,
                        is_self_path: true,
                    }],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );
        let cyc_err = plan_adapter(
            AdapterConfig {
                trait_name: "CycAdapter".into(),
                handler_classes: vec!["CycleH".into()],
                return_ty_str: None,
                return_ty: None,
                use_packages: vec!["dom".into()],
                check_field_values_are_in_range: true,
                prevent_buffer_overruns: true,
                resources_dir: ".".into(),
                manifest_file: "m.txt".into(),
                scan_paths: vec![],
            },
            &reg,
            &cyc,
        )
        .unwrap_err();
        assert!(cyc_err.contains("cyclic"), "cyc_err={cyc_err}");
    }
}
