use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use quote::ToTokens;
use syn::{
    Attribute, FnArg, Item, ItemEnum, ItemFn, ItemImpl, ItemMod, ItemStruct, ItemTrait, Pat,
    ReturnType, Signature, TraitItem, ImplItem, Type, Visibility,
};

#[derive(Debug, Clone)]
pub struct ParamSpec {
    pub name: String,
    pub ty_str: String,
    pub ty: Type,
    pub sbe_path: Option<String>,
    pub is_self_path: bool,
}

#[derive(Debug, Clone)]
pub struct MessageMethodSpec {
    pub message_fqn: String,
    pub method_name: String,
    pub params: Vec<ParamSpec>,
    pub return_ty_str: Option<String>,
    pub return_ty: Option<Type>,
}

#[derive(Debug, Clone)]
pub struct HandlerOrTargetSpec {
    pub package: String,
    pub type_name: String,
    pub methods: Vec<MessageMethodSpec>,
}

#[derive(Debug, Clone)]
pub struct AccessorSpec {
    pub method_name: String,
    pub return_ty_str: String,
    pub return_ty: Type,
    pub sbe_path: Option<String>,
    pub is_self_path: bool,
}

#[derive(Debug, Clone)]
pub enum DomainFactoryKind {
    StructFields,
    FreeFunction(String),
    AssociatedFunction { type_path: String, fn_name: String },
}

#[derive(Debug, Clone)]
pub struct DomainFactorySpec {
    pub package: String,
    pub target_sbe_type: String,
    pub output_ty_str: String,
    pub output_ty: Type,
    pub kind: DomainFactoryKind,
    pub params: Vec<ParamSpec>,
    pub accessors: Vec<AccessorSpec>,
}

#[derive(Debug, Clone)]
pub struct ValueConverterSpec {
    pub package: String,
    pub fn_path: String,
    pub input_ty_str: String,
    pub input_ty: Type,
    pub output_ty_str: String,
    pub output_ty: Type,
}

#[derive(Debug, Clone)]
pub struct DataViewFactorySpec {
    pub package: String,
    pub fn_path: String,
    pub is_struct_default: bool,
    pub view_ty_str: String,
    pub view_ty: Type,
    pub charset: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EnumMappingSpec {
    pub package: String,
    pub enum_name: String,
    pub variants: Vec<(String, Option<String>, bool)>, // (VariantIdent, explicit SBE case name, has_fields)
}

#[derive(Debug, Default, Clone)]
pub struct DiscoveredElements {
    pub handlers: BTreeMap<String, HandlerOrTargetSpec>,
    pub domain_factories: Vec<DomainFactorySpec>,
    pub value_converters: Vec<ValueConverterSpec>,
    pub data_view_factories: Vec<DataViewFactorySpec>,
    pub enums: BTreeMap<String, EnumMappingSpec>,
    pub domain_structs: BTreeMap<String, Vec<ParamSpec>>,
    pub domain_accessors: BTreeMap<String, Vec<AccessorSpec>>,
    pub watched_files: Vec<PathBuf>,
}

impl DiscoveredElements {
    pub fn scan_workspace(manifest_dir: &Path, scan_paths: &[String]) -> Result<Self, String> {
        let mut out = Self::default();
        let paths = if scan_paths.is_empty() {
            vec!["src".to_string()]
        } else {
            scan_paths.to_vec()
        };

        let mut rs_files = Vec::new();
        for p in paths {
            let full = manifest_dir.join(&p);
            collect_rs_files(&full, &mut rs_files)?;
        }
        rs_files.sort();
        rs_files.dedup();

        for file_path in rs_files {
            let src = std::fs::read_to_string(&file_path)
                .map_err(|e| format!("failed to read {}: {e}", file_path.display()))?;
            let parsed = syn::parse_file(&src)
                .map_err(|e| format!("failed to parse {}: {e}", file_path.display()))?;
            out.watched_files.push(file_path);
            let pkg = extract_sbe_package(&parsed.attrs).unwrap_or_else(|| "default".to_string());
            out.visit_items(&parsed.items, &pkg, &[])?;
        }

        // Attach struct fields & impl accessors onto DomainFactory entries that didn't already have them
        let domain_structs = out.domain_structs.clone();
        let domain_accessors = out.domain_accessors.clone();
        for df in &mut out.domain_factories {
            if df.accessors.is_empty() {
                if let Some(accs) = domain_accessors.get(&df.output_ty_str) {
                    df.accessors = accs.clone();
                }
            }
            if df.params.is_empty() {
                if let Some(fields) = domain_structs.get(&df.output_ty_str) {
                    df.params = fields.clone();
                }
            }
        }

        Ok(out)
    }

    fn visit_items(
        &mut self,
        items: &[Item],
        current_pkg: &str,
        mod_prefix: &[String],
    ) -> Result<(), String> {
        for item in items {
            match item {
                Item::Mod(ItemMod {
                    attrs,
                    ident,
                    content: Some((_, inner)),
                    ..
                }) => {
                    let pkg = extract_sbe_package(attrs).unwrap_or_else(|| current_pkg.to_string());
                    let mut next_prefix = mod_prefix.to_vec();
                    next_prefix.push(ident.to_string());
                    self.visit_items(inner, &pkg, &next_prefix)?;
                }
                Item::Struct(st) => {
                    let pkg =
                        extract_sbe_package(&st.attrs).unwrap_or_else(|| current_pkg.to_string());
                    self.collect_struct(st, &pkg, mod_prefix)?;
                }
                Item::Enum(en) => {
                    let pkg =
                        extract_sbe_package(&en.attrs).unwrap_or_else(|| current_pkg.to_string());
                    self.collect_enum(en, &pkg);
                }
                Item::Fn(func) => {
                    let pkg =
                        extract_sbe_package(&func.attrs).unwrap_or_else(|| current_pkg.to_string());
                    self.collect_free_fn(func, &pkg, mod_prefix)?;
                }
                Item::Trait(tr) => {
                    let pkg =
                        extract_sbe_package(&tr.attrs).unwrap_or_else(|| current_pkg.to_string());
                    self.collect_trait(tr, &pkg)?;
                }
                Item::Impl(imp) => {
                    let pkg =
                        extract_sbe_package(&imp.attrs).unwrap_or_else(|| current_pkg.to_string());
                    self.collect_impl(imp, &pkg, mod_prefix)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn collect_struct(
        &mut self,
        st: &ItemStruct,
        pkg: &str,
        mod_prefix: &[String],
    ) -> Result<(), String> {
        let name = st.ident.to_string();
        let params: Vec<ParamSpec> = st
            .fields
            .iter()
            .filter_map(|f| {
                let ident = f.ident.as_ref()?.to_string();
                let (sbe_path, is_self_path) = parse_sbe_path(&f.attrs);
                Some(ParamSpec {
                    name: ident,
                    ty_str: normalize_type(&f.ty),
                    ty: f.ty.clone(),
                    sbe_path,
                    is_self_path,
                })
            })
            .collect();
        self.domain_structs.insert(name.clone(), params.clone());

        if let Some(target_msg) = extract_string_attr(&st.attrs, "domain_factory") {
            let output_ty: Type = syn::parse_str(&name).map_err(|e| e.to_string())?;
            self.domain_factories.push(DomainFactorySpec {
                package: pkg.to_string(),
                target_sbe_type: target_msg,
                output_ty_str: normalize_type(&output_ty),
                output_ty,
                kind: DomainFactoryKind::StructFields,
                params,
                accessors: Vec::new(),
            });
        }

        if let Some(charset) = parse_data_view_factory_attr(&st.attrs)? {
            let path_str = qualify_path(mod_prefix, &name);
            let view_ty: Type = syn::parse_str(&name).map_err(|e| e.to_string())?;
            self.data_view_factories.push(DataViewFactorySpec {
                package: pkg.to_string(),
                fn_path: path_str,
                is_struct_default: true,
                view_ty_str: normalize_type(&view_ty),
                view_ty,
                charset,
            });
        }

        Ok(())
    }

    fn collect_enum(&mut self, en: &ItemEnum, pkg: &str) {
        let name = en.ident.to_string();
        let mut variants = Vec::new();
        for v in &en.variants {
            let mapped = extract_string_attr(&v.attrs, "sbe_enum_case_name");
            let has_fields = !matches!(v.fields, syn::Fields::Unit);
            variants.push((v.ident.to_string(), mapped, has_fields));
        }
        self.enums.insert(
            name.clone(),
            EnumMappingSpec {
                package: pkg.to_string(),
                enum_name: name,
                variants,
            },
        );
    }

    fn collect_free_fn(
        &mut self,
        func: &ItemFn,
        pkg: &str,
        mod_prefix: &[String],
    ) -> Result<(), String> {
        let fn_name = func.sig.ident.to_string();
        let qualified = qualify_path(mod_prefix, &fn_name);
        self.collect_fn_attrs(&func.attrs, &func.sig, pkg, &qualified, None)
    }

    fn collect_trait(&mut self, tr: &ItemTrait, pkg: &str) -> Result<(), String> {
        let type_name = tr.ident.to_string();
        let mut methods = Vec::new();
        for item in &tr.items {
            if let TraitItem::Fn(m) = item {
                if let Some(msg) = extract_string_attr(&m.attrs, "sbe_message") {
                    methods.push(sig_to_message_method(&m.sig, msg)?);
                }
            }
        }
        if !methods.is_empty() {
            let entry = self
                .handlers
                .entry(type_name.clone())
                .or_insert_with(|| HandlerOrTargetSpec {
                    package: pkg.to_string(),
                    type_name,
                    methods: Vec::new(),
                });
            entry.methods.extend(methods);
        }
        Ok(())
    }

    fn collect_impl(
        &mut self,
        imp: &ItemImpl,
        pkg: &str,
        mod_prefix: &[String],
    ) -> Result<(), String> {
        let type_name = normalize_type(&imp.self_ty);
        let type_path = qualify_path(mod_prefix, &type_name);
        let mut methods = Vec::new();
        let mut accessors = Vec::new();

        for item in &imp.items {
            if let ImplItem::Fn(m) = item {
                if let Some(msg) = extract_string_attr(&m.attrs, "sbe_message") {
                    methods.push(sig_to_message_method(&m.sig, msg)?);
                }
                let m_pkg =
                    extract_sbe_package(&m.attrs).unwrap_or_else(|| pkg.to_string());
                let qualified_assoc = format!("{type_path}::{}", m.sig.ident);
                self.collect_fn_attrs(
                    &m.attrs,
                    &m.sig,
                    &m_pkg,
                    &qualified_assoc,
                    Some((&type_name, &type_path)),
                )?;

                // Zero-arg &self accessors (plus optional #[sbe_path]) for Domain object Proxy extraction
                let only_self = m.sig.inputs.len() == 1
                    && matches!(m.sig.inputs.first(), Some(FnArg::Receiver(_)));
                if only_self {
                    if let ReturnType::Type(_, rty) = &m.sig.output {
                        let (sbe_path, is_self_path) = parse_sbe_path(&m.attrs);
                        let is_pub = matches!(m.vis, Visibility::Public(_)) || sbe_path.is_some();
                        if is_pub {
                            accessors.push(AccessorSpec {
                                method_name: m.sig.ident.to_string(),
                                return_ty_str: normalize_type(rty),
                                return_ty: (*rty.clone()),
                                sbe_path,
                                is_self_path,
                            });
                        }
                    }
                }
            }
        }

        if !methods.is_empty() {
            let entry = self
                .handlers
                .entry(type_name.clone())
                .or_insert_with(|| HandlerOrTargetSpec {
                    package: pkg.to_string(),
                    type_name: type_name.clone(),
                    methods: Vec::new(),
                });
            entry.methods.extend(methods);
        }
        if !accessors.is_empty() {
            self.domain_accessors
                .entry(type_name)
                .or_default()
                .extend(accessors);
        }
        Ok(())
    }

    fn collect_fn_attrs(
        &mut self,
        attrs: &[Attribute],
        sig: &Signature,
        pkg: &str,
        qualified_fn: &str,
        owner_type: Option<(&str, &str)>,
    ) -> Result<(), String> {
        if let Some(target_msg) = extract_string_attr(attrs, "domain_factory") {
            let output_ty = match &sig.output {
                ReturnType::Type(_, ty) => (**ty).clone(),
                ReturnType::Default => {
                    return Err(format!(
                        "#[domain_factory] function '{qualified_fn}' must have a non-unit return type"
                    ))
                }
            };
            let params = extract_non_self_params(sig);
            let kind = match owner_type {
                Some((_, tpath)) => DomainFactoryKind::AssociatedFunction {
                    type_path: tpath.to_string(),
                    fn_name: sig.ident.to_string(),
                },
                None => DomainFactoryKind::FreeFunction(qualified_fn.to_string()),
            };
            self.domain_factories.push(DomainFactorySpec {
                package: pkg.to_string(),
                target_sbe_type: target_msg,
                output_ty_str: normalize_type(&output_ty),
                output_ty,
                kind,
                params,
                accessors: Vec::new(),
            });
        }

        if has_flag_attr(attrs, "value_converter") {
            let non_self: Vec<ParamSpec> = extract_non_self_params(sig);
            if non_self.len() != 1 {
                return Err(format!(
                    "#[value_converter] function '{qualified_fn}' must accept exactly 1 parameter"
                ));
            }
            let output_ty = match &sig.output {
                ReturnType::Type(_, ty) => (**ty).clone(),
                ReturnType::Default => {
                    return Err(format!(
                        "#[value_converter] function '{qualified_fn}' must return a value"
                    ))
                }
            };
            let input = &non_self[0];
            self.value_converters.push(ValueConverterSpec {
                package: pkg.to_string(),
                fn_path: qualified_fn.to_string(),
                input_ty_str: input.ty_str.clone(),
                input_ty: input.ty.clone(),
                output_ty_str: normalize_type(&output_ty),
                output_ty,
            });
        }

        if let Some(charset) = parse_data_view_factory_attr(attrs)? {
            let non_self = extract_non_self_params(sig);
            if !non_self.is_empty() {
                return Err(format!(
                    "#[data_view_factory] function '{qualified_fn}' must take zero arguments"
                ));
            }
            let view_ty = match &sig.output {
                ReturnType::Type(_, ty) => (**ty).clone(),
                ReturnType::Default => {
                    return Err(format!(
                        "#[data_view_factory] function '{qualified_fn}' must return the view type"
                    ))
                }
            };
            self.data_view_factories.push(DataViewFactorySpec {
                package: pkg.to_string(),
                fn_path: qualified_fn.to_string(),
                is_struct_default: false,
                view_ty_str: normalize_type(&view_ty),
                view_ty,
                charset,
            });
        }

        Ok(())
    }
}

fn qualify_path(prefix: &[String], name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{}::{name}", prefix.join("::"))
    }
}

fn sig_to_message_method(sig: &Signature, message_fqn: String) -> Result<MessageMethodSpec, String> {
    let params = extract_non_self_params(sig);
    let (return_ty_str, return_ty) = match &sig.output {
        ReturnType::Default => (None, None),
        ReturnType::Type(_, ty) => (Some(normalize_type(ty)), Some((**ty).clone())),
    };
    Ok(MessageMethodSpec {
        message_fqn,
        method_name: sig.ident.to_string(),
        params,
        return_ty_str,
        return_ty,
    })
}

fn extract_non_self_params(sig: &Signature) -> Vec<ParamSpec> {
    let mut out = Vec::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pat_ty) = arg {
            let name = match &*pat_ty.pat {
                Pat::Ident(pi) => pi.ident.to_string(),
                other => other.to_token_stream().to_string(),
            };
            let (sbe_path, is_self_path) = parse_sbe_path(&pat_ty.attrs);
            out.push(ParamSpec {
                name,
                ty_str: normalize_type(&pat_ty.ty),
                ty: (*pat_ty.ty).clone(),
                sbe_path,
                is_self_path,
            });
        }
    }
    out
}

pub fn normalize_type(ty: &Type) -> String {
    ty.to_token_stream()
        .to_string()
        .replace("& ", "&")
        .replace(" , ", ",")
        .replace(" < ", "<")
        .replace(" >", ">")
        .replace(" :: ", "::")
}

fn collect_rs_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_file() {
        if path.extension().is_some_and(|e| e == "rs") {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    let entries = std::fs::read_dir(path)
        .map_err(|e| format!("failed to scan {}: {e}", path.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out)?;
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
    Ok(())
}

pub fn has_flag_attr(attrs: &[Attribute], target: &str) -> bool {
    attrs.iter().any(|a| attr_name(a).as_deref() == Some(target))
}

pub fn attr_name(attr: &Attribute) -> Option<String> {
    attr.path().segments.last().map(|s| s.ident.to_string())
}

pub fn extract_sbe_package(attrs: &[Attribute]) -> Option<String> {
    extract_string_attr(attrs, "sbe_package")
}

pub fn extract_string_attr(attrs: &[Attribute], target: &str) -> Option<String> {
    for attr in attrs {
        if attr_name(attr).as_deref() == Some(target) {
            if let Ok(lit) = attr.parse_args::<syn::LitStr>() {
                return Some(lit.value());
            }
        }
    }
    None
}

pub fn parse_sbe_path(attrs: &[Attribute]) -> (Option<String>, bool) {
    for attr in attrs {
        if attr_name(attr).as_deref() == Some("sbe_path") {
            if let Ok(lit) = attr.parse_args::<syn::LitStr>() {
                let val = lit.value();
                if val == "SELF" || val == "SbePath::SELF" {
                    return (None, true);
                }
                return (Some(val), false);
            }
            let ts = attr
                .meta
                .require_list()
                .map(|l| l.tokens.to_string())
                .unwrap_or_default();
            let trimmed = ts.trim();
            if trimmed == "SELF" || trimmed.ends_with("SELF") {
                return (None, true);
            }
        }
    }
    (None, false)
}

pub fn parse_data_view_factory_attr(
    attrs: &[Attribute],
) -> Result<Option<Option<String>>, String> {
    parse_data_view_factory_attr_opt(attrs)
}

fn parse_data_view_factory_attr_opt(attrs: &[Attribute]) -> Result<Option<Option<String>>, String> {
    for attr in attrs {
        if attr_name(attr).as_deref() == Some("data_view_factory") {
            match &attr.meta {
                syn::Meta::Path(_) => return Ok(Some(None)),
                syn::Meta::List(list) => {
                    let tokens = list.tokens.to_string();
                    if tokens.trim().is_empty() {
                        return Ok(Some(None));
                    }
                    let mut charset = None;
                    list.parse_nested_meta(|meta| {
                        if meta.path.is_ident("charset") {
                            let val: syn::LitStr = meta.value()?.parse()?;
                            charset = Some(val.value());
                            Ok(())
                        } else {
                            Err(meta.error("expected `charset = \"...\"`"))
                        }
                    })
                    .map_err(|e| format!("invalid #[data_view_factory] attribute: {e}"))?;
                    return Ok(Some(charset));
                }
                syn::Meta::NameValue(_) => {
                    return Err("invalid #[data_view_factory] syntax".into());
                }
            }
        }
    }
    Ok(None)
}
