use std::collections::{BTreeMap, BTreeSet};

use syn::Type;

use crate::discovery::{
    normalize_type, DataViewFactorySpec, DiscoveredElements, DomainFactoryKind, DomainFactorySpec,
    EnumMappingSpec, MessageMethodSpec, ParamSpec, ValueConverterSpec,
};
use crate::schema::{
    ByteOrder, DataField, EnumDef, MessageSchema, Presence, PrimitiveKind, PrimitiveTypeDef,
    SchemaRegistry, TypeRef,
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

#[derive(Debug, Clone)]
pub enum ValueAccessSource {
    ParamIdent(String),
    StructField { root_param: String, field: String },
    AccessorMethod { root_param: String, method: String, deref: bool },
}

#[derive(Debug, Clone)]
pub enum BoundLeaf {
    PrimitiveBlock {
        offset: usize,
        since_version: u16,
        def: PrimitiveTypeDef,
        byte_order: ByteOrder,
        converter_fn: Option<String>,
        expected_ty: Type,
    },
    FixedArray {
        offset: usize,
        since_version: u16,
        def: PrimitiveTypeDef,
        byte_order: ByteOrder,
        as_string: bool,
        as_owned_string: bool,
        as_owned_vec: bool,
        view_factory: Option<DataViewFactorySpec>,
        converter_fn: Option<String>,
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
        converter_fn: Option<String>,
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

#[derive(Debug, Clone)]
pub struct AdapterPlan {
    pub config: AdapterConfig,
    pub handlers: Vec<(String, String)>, // (type_name, fn_suffix)
    pub messages: Vec<MappedMessage>,
    pub used_enums: BTreeMap<String, (EnumDef, EnumMappingSpec, ByteOrder)>,
    pub return_mappers: Vec<(String, Type)>, // distinct handler return types needing map_handler_result
    pub needs_default_result: bool,
}

#[derive(Debug, Clone)]
pub struct ProxyPlan {
    pub config: ProxyConfig,
    pub messages: Vec<MappedMessage>,
    pub used_enums: BTreeMap<String, (EnumDef, EnumMappingSpec, ByteOrder)>,
}

pub fn normalize_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

pub fn strip_get_prefix(s: &str) -> &str {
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
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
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

pub fn plan_adapter(
    config: AdapterConfig,
    registry: &SchemaRegistry,
    discovered: &DiscoveredElements,
) -> Result<AdapterPlan, String> {
    let exposed: BTreeSet<&str> = config.use_packages.iter().map(|s| s.as_str()).collect();
    let resolver = Resolver::new(discovered, &exposed);

    let mut handlers = Vec::new();
    let mut messages = Vec::new();
    let mut used_enums = BTreeMap::new();
    let mut return_mappers_seen = BTreeSet::new();
    let mut return_mappers = Vec::new();
    let mut seen_template_ids = BTreeSet::new();

    for hname in &config.handler_classes {
        let handler = discovered.handlers.get(hname).ok_or_else(|| {
            format!("handler class '{hname}' not found or has no #[sbe_message] methods")
        })?;
        handlers.push((hname.clone(), to_snake_case(hname)));

        for method in &handler.methods {
            let msg_schema = registry.lookup_message(&method.message_fqn)?;
            if !seen_template_ids.insert((msg_schema.schema_id, msg_schema.id)) {
                return Err(format!(
                    "duplicate adapter mapping for schema {} template {}",
                    msg_schema.schema_id, msg_schema.id
                ));
            }
            let bindings = resolver.bind_params(
                msg_schema,
                &method.params,
                false,
                &mut used_enums,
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

    let adapter_ret_is_unit = config
        .return_ty_str
        .as_deref()
        .is_none_or(|s| is_same_type(s, "()"));
    let needs_default_result = !return_mappers.is_empty() || !adapter_ret_is_unit;

    Ok(AdapterPlan {
        config,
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
    let exposed: BTreeSet<&str> = config.use_packages.iter().map(|s| s.as_str()).collect();
    let resolver = Resolver::new(discovered, &exposed);

    let mut messages = Vec::new();
    let mut used_enums = BTreeMap::new();

    for tname in &config.target_classes {
        let target = discovered.handlers.get(tname).ok_or_else(|| {
            format!("target class '{tname}' not found or has no #[sbe_message] methods")
        })?;
        for method in &target.methods {
            let msg_schema = registry.lookup_message(&method.message_fqn)?;
            let bindings =
                resolver.bind_params(msg_schema, &method.params, true, &mut used_enums)?;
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

struct Resolver<'a> {
    discovered: &'a DiscoveredElements,
    exposed_packages: &'a BTreeSet<&'a str>,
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
        params: &[ParamSpec],
        strip_get: bool,
        used_enums: &mut BTreeMap<String, (EnumDef, EnumMappingSpec, ByteOrder)>,
    ) -> Result<Vec<BoundParam>, String> {
        let mut out = Vec::with_capacity(params.len());
        for p in params {
            let leaf = self.resolve_param(msg, p, strip_get, used_enums)?;
            out.push(BoundParam {
                param_name: p.name.clone(),
                param_ty: p.ty.clone(),
                param_ty_str: p.ty_str.clone(),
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
        used_enums: &mut BTreeMap<String, (EnumDef, EnumMappingSpec, ByteOrder)>,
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
                    self.is_exposed(&df.package)
                        && df.target_sbe_type == msg.fqn
                        && is_same_type(&df.output_ty_str, base_ty_str)
                })
                .collect();
            if matching.len() > 1 {
                return Err(format!(
                    "ambiguous #[domain_factory] for message '{}' and type '{}'",
                    msg.fqn, base_ty_str
                ));
            }
            if let Some(factory) = matching.first() {
                let sub_bindings =
                    self.bind_params(msg, &factory.params, strip_get, used_enums)?;
                return Ok(BoundLeaf::SelfMessageFactory {
                    factory: (*factory).clone(),
                    bindings: sub_bindings,
                });
            }
            if strip_get {
                if let Some(fields) = self.discovered.domain_structs.get(base_ty_str) {
                    let df = DomainFactorySpec {
                        package: "default".into(),
                        target_sbe_type: msg.fqn.clone(),
                        output_ty_str: base_ty_str.to_string(),
                        output_ty: syn::parse_str(base_ty_str).map_err(|e| e.to_string())?,
                        kind: DomainFactoryKind::StructFields,
                        params: fields.clone(),
                        accessors: self
                            .discovered
                            .domain_accessors
                            .get(base_ty_str)
                            .cloned()
                            .unwrap_or_default(),
                    };
                    let sub_bindings =
                        self.bind_params(msg, fields, strip_get, used_enums)?;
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
        if let Some(grp) = msg
            .groups
            .iter()
            .find(|g| normalize_ident(&g.name) == normalize_ident(raw_path))
        {
            return Ok(BoundLeaf::RepeatingGroup {
                group_name: grp.name.clone(),
                target_ty: param.ty.clone(),
            });
        }

        // 3. Check var-length <data> fields
        if let Some((idx, df)) = msg
            .data_fields
            .iter()
            .enumerate()
            .find(|(_, d)| normalize_ident(&d.name) == normalize_ident(raw_path))
        {
            return self.bind_var_data(idx, df, msg.byte_order, param, strip_get);
        }

        // 4. Dotted composite/bitset path e.g. "someComposite.timestamp" or "someSet.myFlag"
        if let Some((head, tail)) = raw_path.split_once('.') {
            if let Some(mf) = msg
                .fields
                .iter()
                .find(|f| normalize_ident(&f.name) == normalize_ident(head))
            {
                return self.bind_nested_path(
                    mf.offset,
                    mf.since_version,
                    &mf.ty,
                    tail,
                    msg.byte_order,
                    param,
                    strip_get,
                    used_enums,
                );
            }
            return Ok(BoundLeaf::Unmapped {
                param_name: param.name.clone(),
                target_ty: param.ty.clone(),
            });
        }

        // 5. Direct message field lookup
        let Some(mf) = msg
            .fields
            .iter()
            .find(|f| normalize_ident(&f.name) == normalize_ident(raw_path))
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
            &mf.ty,
            msg.byte_order,
            param,
            strip_get,
            used_enums,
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
        used_enums: &mut BTreeMap<String, (EnumDef, EnumMappingSpec, ByteOrder)>,
    ) -> Result<BoundLeaf, String> {
        match ty_ref {
            TypeRef::Composite(comp) => {
                if let Some((head, rest)) = tail.split_once('.') {
                    if let Some(cf) = comp
                        .fields
                        .iter()
                        .find(|f| normalize_ident(&f.name) == normalize_ident(head))
                    {
                        return self.bind_nested_path(
                            base_offset + cf.offset,
                            since_version,
                            &cf.kind,
                            rest,
                            byte_order,
                            param,
                            strip_get,
                            used_enums,
                        );
                    }
                } else if let Some(cf) = comp
                    .fields
                    .iter()
                    .find(|f| normalize_ident(&f.name) == normalize_ident(tail))
                {
                    return self.bind_type_ref(
                        base_offset + cf.offset,
                        since_version,
                        Presence::Required,
                        &cf.kind,
                        byte_order,
                        param,
                        strip_get,
                        used_enums,
                    );
                }
                Ok(BoundLeaf::Unmapped {
                    param_name: param.name.clone(),
                    target_ty: param.ty.clone(),
                })
            }
            TypeRef::Set(set) => {
                if let Some(choice) = set
                    .choices
                    .iter()
                    .find(|c| normalize_ident(&c.name) == normalize_ident(tail))
                {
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
        ty_ref: &TypeRef,
        byte_order: ByteOrder,
        param: &ParamSpec,
        strip_get: bool,
        used_enums: &mut BTreeMap<String, (EnumDef, EnumMappingSpec, ByteOrder)>,
    ) -> Result<BoundLeaf, String> {
        let base_ty_str = strip_ref_prefix(&param.ty_str);
        match ty_ref {
            TypeRef::Primitive(p) => {
                let mut eff_p = p.clone();
                if presence != Presence::Required {
                    eff_p.presence = presence;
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
                let default_ty_str = eff_p.primitive.rust_ident();
                let default_ty: Type = syn::parse_str(default_ty_str).unwrap();
                // Identity conversion wins over @ValueConverter when both apply!
                if is_same_type(base_ty_str, default_ty_str) {
                    return Ok(BoundLeaf::PrimitiveBlock {
                        offset,
                        since_version,
                        def: eff_p,
                        byte_order,
                        converter_fn: None,
                        expected_ty: default_ty,
                    });
                }
                if let Some(conv) =
                    self.find_unique_converter(default_ty_str, &param.ty_str, strip_get)?
                {
                    return Ok(BoundLeaf::PrimitiveBlock {
                        offset,
                        since_version,
                        def: eff_p,
                        byte_order,
                        converter_fn: Some(conv.fn_path.clone()),
                        expected_ty: default_ty,
                    });
                }
                Ok(BoundLeaf::Unmapped {
                    param_name: param.name.clone(),
                    target_ty: param.ty.clone(),
                })
            }
            TypeRef::Enum(edef) => {
                let enum_name = base_ty_str
                    .rsplit("::")
                    .next()
                    .unwrap_or(base_ty_str);
                if let Some(espec) = self.discovered.enums.get(enum_name) {
                    // Verify every mapped unit variant matches a validValue (allowing NullVal / tuple fallback variants)
                    for (var_name, explicit, has_fields) in &espec.variants {
                        if *has_fields || (explicit.is_none() && var_name.eq_ignore_ascii_case("NullVal")) {
                            continue;
                        }
                        let target_case = explicit.as_deref().unwrap_or(var_name.as_str());
                        if !edef
                            .cases
                            .iter()
                            .any(|c| normalize_ident(&c.name) == normalize_ident(target_case))
                        {
                            return Err(format!(
                                "enum variant '{enum_name}::{var_name}' (mapped to '{target_case}') does not match any validValue in SBE enum '{}'",
                                edef.name
                            ));
                        }
                    }
                    used_enums.insert(
                        enum_name.to_string(),
                        (edef.clone(), espec.clone(), byte_order),
                    );
                    let enum_ty: Type = syn::parse_str(base_ty_str).map_err(|e| e.to_string())?;
                    return Ok(BoundLeaf::EnumField {
                        offset,
                        since_version,
                        enum_def: edef.clone(),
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
                let matching: Vec<&DomainFactorySpec> = self
                    .discovered
                    .domain_factories
                    .iter()
                    .filter(|df| {
                        self.is_exposed(&df.package)
                            && (df.target_sbe_type == comp.name
                                || df.target_sbe_type.ends_with(&format!(".{}", comp.name)))
                            && is_same_type(&df.output_ty_str, base_ty_str)
                    })
                    .collect();
                if matching.len() > 1 {
                    return Err(format!(
                        "ambiguous #[domain_factory] for composite '{}' and type '{}'",
                        comp.name, base_ty_str
                    ));
                }
                if let Some(factory) = matching.first() {
                    let mut sub_bindings = Vec::with_capacity(factory.params.len());
                    for cp in &factory.params {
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
                            used_enums,
                        )?;
                        sub_bindings.push(BoundParam {
                            param_name: cp.name.clone(),
                            param_ty: cp.ty.clone(),
                            param_ty_str: cp.ty_str.clone(),
                            binding: b,
                        });
                    }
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
            TypeRef::Set(_) => Ok(BoundLeaf::Unmapped {
                param_name: param.name.clone(),
                target_ty: param.ty.clone(),
            }),
        }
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
        let is_char_text = def.primitive == PrimitiveKind::Char
            && def
                .character_encoding
                .as_deref()
                .is_none_or(|c| !c.eq_ignore_ascii_case("null"));
        let expected_ty_str = if is_char_text { "&str" } else { "&[u8]" };
        let expected_ty: Type = syn::parse_str(expected_ty_str).unwrap();

        // Identity representations
        if is_char_text && (is_same_type(&param.ty_str, "&str") || is_same_type(base_ty, "str") || is_same_type(base_ty, "String")) {
            return Ok(BoundLeaf::FixedArray {
                offset,
                since_version,
                def: def.clone(),
                byte_order,
                as_string: true,
                as_owned_string: is_same_type(base_ty, "String"),
                as_owned_vec: false,
                view_factory: None,
                converter_fn: None,
                expected_ty,
            });
        }
        if is_same_type(&param.ty_str, "&[u8]") || is_same_type(base_ty, "[u8]") || is_same_type(base_ty, "Vec<u8>") {
            return Ok(BoundLeaf::FixedArray {
                offset,
                since_version,
                def: def.clone(),
                byte_order,
                as_string: false,
                as_owned_string: false,
                as_owned_vec: is_same_type(base_ty, "Vec<u8>"),
                view_factory: None,
                converter_fn: None,
                expected_ty,
            });
        }

        // @DataViewFactory matching param type & charset
        if let Some(vf) = self.find_unique_data_view(
            base_ty,
            def.character_encoding.as_deref(),
        )? {
            return Ok(BoundLeaf::FixedArray {
                offset,
                since_version,
                def: def.clone(),
                byte_order,
                as_string: is_char_text,
                as_owned_string: false,
                as_owned_vec: false,
                view_factory: Some(vf),
                converter_fn: None,
                expected_ty,
            });
        }

        // @ValueConverter fallback
        if let Some(conv) = self.find_unique_converter(expected_ty_str, &param.ty_str, strip_get)? {
            return Ok(BoundLeaf::FixedArray {
                offset,
                since_version,
                def: def.clone(),
                byte_order,
                as_string: is_char_text,
                as_owned_string: false,
                as_owned_vec: false,
                view_factory: None,
                converter_fn: Some(conv.fn_path.clone()),
                expected_ty,
            });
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
                converter_fn: None,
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
                converter_fn: None,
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
                converter_fn: None,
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
                converter_fn: Some(conv.fn_path.clone()),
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
    ) -> Result<Option<&ValueConverterSpec>, String> {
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
                    is_same_type(strip_ref_prefix(&vc.input_ty_str), sbe_default_ty)
                        && is_same_type(strip_ref_prefix(&vc.output_ty_str), domain_base)
                } else {
                    is_same_type(strip_ref_prefix(&vc.input_ty_str), domain_base)
                        && is_same_type(strip_ref_prefix(&vc.output_ty_str), sbe_default_ty)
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
        Ok(matches.into_iter().next())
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
                    Some(req) => field_charset
                        .is_some_and(|fc| fc.eq_ignore_ascii_case(req)),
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
