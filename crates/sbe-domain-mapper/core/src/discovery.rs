use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use quote::ToTokens;
use syn::{
    Attribute, FnArg, GenericArgument, Item, ItemEnum, ItemFn, ItemImpl, ItemMod, ItemStruct,
    ItemTrait, Pat, PathArguments, ReturnType, Signature, TraitItem, ImplItem, Type, Visibility,
};

const MAX_SCAN_DIR_DEPTH: usize = 64;
const MAX_SCAN_RS_FILES: usize = 4_096;

#[derive(Debug, Clone)]
pub struct ParamSpec {
    pub name: String,
    pub ty_str: String,
    pub ty: Type,
    pub sbe_path: Option<String>,
    pub is_self_path: bool,
}

impl ParamSpec {
    /// Parse a Rust type expression into a [`ParamSpec`] for programmatic callers.
    pub fn from_type_str(name: String, ty_str: String) -> Option<Self> {
        syn::parse_str::<syn::Ident>(&name).ok()?;
        let ty = syn::parse_str(&ty_str).ok()?;
        Some(Self {
            name,
            ty_str,
            ty,
            sbe_path: None,
            is_self_path: false,
        })
    }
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
    pub output_ty_path: Option<String>,
    pub output_ty: Type,
    pub kind: DomainFactoryKind,
    pub has_self_receiver: bool,
    pub owner_type_path: Option<String>,
    pub params: Vec<ParamSpec>,
    pub accessors: Vec<AccessorSpec>,
}

#[derive(Debug, Clone)]
pub struct ValueConverterSpec {
    pub package: String,
    pub fn_path: String,
    pub has_self_receiver: bool,
    pub owner_type_path: Option<String>,
    pub input_ty_str: String,
    pub input_ty: Type,
    pub output_ty_str: String,
    pub output_ty: Type,
}

#[derive(Debug, Clone)]
pub struct DataViewFactorySpec {
    pub package: String,
    pub fn_path: String,
    pub has_self_receiver: bool,
    pub owner_type_path: Option<String>,
    pub is_struct_default: bool,
    pub borrows_buffer: bool,
    pub view_ty_str: String,
    pub view_ty: Type,
    pub charset: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EnumMappingSpec {
    pub package: String,
    pub enum_name: String,
    pub type_path: String,
    pub variants: Vec<(String, Option<String>, bool)>, // (VariantIdent, explicit SBE case name, has_fields)
    pub variant_payload_tys: BTreeMap<String, Option<String>>,
    pub invalid_variants: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct DiscoveredElements {
    pub handlers: BTreeMap<String, HandlerOrTargetSpec>,
    pub domain_factories: Vec<DomainFactorySpec>,
    pub value_converters: Vec<ValueConverterSpec>,
    pub data_view_factories: Vec<DataViewFactorySpec>,
    pub enums: BTreeMap<String, EnumMappingSpec>,
    pub enums_by_path: BTreeMap<String, EnumMappingSpec>,
    pub ambiguous_enum_names: BTreeSet<String>,
    pub domain_structs: BTreeMap<String, Vec<ParamSpec>>,
    pub domain_accessors: BTreeMap<String, Vec<AccessorSpec>>,
    pub watched_files: Vec<PathBuf>,
}

const MAX_RS_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WORKSPACE_RS_BYTES: u64 = 64 * 1024 * 1024;

impl DiscoveredElements {
    pub fn scan_workspace(manifest_dir: &Path, scan_paths: &[String]) -> Result<Self, String> {
        let mut out = Self::default();
        let paths = if scan_paths.is_empty() {
            vec!["src".to_string()]
        } else {
            scan_paths.to_vec()
        };
        let canon_manifest = std::fs::canonicalize(manifest_dir).map_err(|e| {
            format!(
                "failed to resolve manifest directory {}: {e}",
                manifest_dir.display()
            )
        })?;

        let mut rs_files = Vec::new();
        let mut visited_dirs = HashSet::new();
        for p in paths {
            let p_path = Path::new(&p);
            if p_path.is_relative() {
                if p_path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)))
                {
                    return Err(format!("relative scan_path '{p}' must not contain '..' or root components"));
                }
                let full = manifest_dir.join(p_path);
                if full.exists() {
                    let canon_full = std::fs::canonicalize(&full)
                        .map_err(|e| format!("failed to canonicalize {}: {e}", full.display()))?;
                    if !canon_full.starts_with(&canon_manifest) {
                        return Err(format!(
                            "scan_path '{p}' escapes manifest directory '{}'",
                            canon_manifest.display()
                        ));
                    }
                    collect_rs_files(&canon_full, &mut visited_dirs, &mut rs_files, 0)?;
                }
            } else if p_path.symlink_metadata().is_ok() {
                let canon_full = std::fs::canonicalize(p_path)
                    .map_err(|e| format!("failed to canonicalize {}: {e}", p_path.display()))?;
                if !canon_full.starts_with(&canon_manifest) {
                    return Err(format!(
                        "scan_path '{p}' escapes manifest directory '{}'",
                        canon_manifest.display()
                    ));
                }
                collect_rs_files(&canon_full, &mut visited_dirs, &mut rs_files, 0)?;
            }
        }
        rs_files.sort();
        rs_files.dedup();

        let mut total_read = 0u64;
        for file_path in rs_files {
            use std::io::Read;
            let file = crate::schema::open_nofollow_nonblock_regular(&file_path)
                .map_err(|e| format!("failed to open {}: {e}", file_path.display()))?;
            let cap = MAX_RS_FILE_BYTES.min(MAX_WORKSPACE_RS_BYTES.saturating_sub(total_read));
            let mut buf = Vec::new();
            file.take(cap.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed to read {}: {e}", file_path.display()))?;
            if (buf.len() as u64) > cap {
                return Err(format!(
                    "Rust source file '{}' exceeds scan size limit",
                    file_path.display()
                ));
            }
            total_read = total_read.saturating_add(buf.len() as u64);
            let src = String::from_utf8(buf)
                .map_err(|e| format!("non-UTF-8 Rust source {}: {e}", file_path.display()))?;
            let parsed = syn::parse_file(&src)
                .map_err(|e| format!("failed to parse {}: {e}", file_path.display()))?;
            let mod_prefix = file_mod_prefix(manifest_dir, &file_path);
            out.watched_files.push(file_path);
            let pkg = extract_sbe_package(&parsed.attrs).unwrap_or_else(|| "default".to_string());
            out.visit_items(&parsed.items, &pkg, &mod_prefix)?;
        }

        // Attach struct fields & impl accessors onto DomainFactory entries that didn't already have them
        let domain_structs = out.domain_structs.clone();
        let domain_accessors = out.domain_accessors.clone();
        for df in &mut out.domain_factories {
            if df.accessors.is_empty() {
                let accs = df
                    .output_ty_path
                    .as_deref()
                    .and_then(|p| domain_accessors.get(p))
                    .or_else(|| domain_accessors.get(&df.output_ty_str));
                if let Some(accs) = accs {
                    df.accessors = accs.clone();
                }
            }
            if df.params.is_empty() {
                let fields = df
                    .output_ty_path
                    .as_deref()
                    .and_then(|p| domain_structs.get(p))
                    .or_else(|| domain_structs.get(&df.output_ty_str));
                if let Some(fields) = fields {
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
                    self.collect_enum(en, &pkg, mod_prefix)?;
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
        let path_str = qualify_path(mod_prefix, &name);
        let mut params = Vec::new();
        for f in &st.fields {
            if let Some(ident) = f.ident.as_ref() {
                let (sbe_path, is_self_path) = parse_sbe_path(&f.attrs)?;
                params.push(ParamSpec {
                    name: ident.to_string(),
                    ty_str: normalize_type(&f.ty),
                    ty: f.ty.clone(),
                    sbe_path,
                    is_self_path,
                });
            }
        }
        self.domain_structs.insert(name.clone(), params.clone());
        self.domain_structs.insert(path_str.clone(), params.clone());

        if let Some(target_msg) = extract_string_attr(&st.attrs, "domain_factory") {
            let output_ty: Type = syn::parse_str(&name).map_err(|e| e.to_string())?;
            self.domain_factories.push(DomainFactorySpec {
                package: pkg.to_string(),
                target_sbe_type: target_msg,
                output_ty_str: normalize_type(&output_ty),
                output_ty_path: Some(path_str.clone()),
                output_ty,
                kind: DomainFactoryKind::StructFields,
                has_self_receiver: false,
                owner_type_path: None,
                params,
                accessors: Vec::new(),
            });
        }

        if let Some(charset) = parse_data_view_factory_attr(&st.attrs)? {
            let view_ty: Type = syn::parse_str(&name).map_err(|e| e.to_string())?;
            self.data_view_factories.push(DataViewFactorySpec {
                package: pkg.to_string(),
                fn_path: path_str,
                has_self_receiver: false,
                owner_type_path: None,
                is_struct_default: true,
                borrows_buffer: st.generics.lifetimes().next().is_some(),
                view_ty_str: normalize_type(&view_ty),
                view_ty,
                charset,
            });
        }

        Ok(())
    }

    fn collect_enum(
        &mut self,
        en: &ItemEnum,
        pkg: &str,
        mod_prefix: &[String],
    ) -> Result<(), String> {
        let name = en.ident.to_string();
        let type_path = qualify_path(mod_prefix, &name);
        let mut variants = Vec::new();
        let mut variant_payload_tys = BTreeMap::new();
        let mut invalid_variants = Vec::new();
        for v in &en.variants {
            let vname = v.ident.to_string();
            let mapped = extract_required_string_attr(&v.attrs, "sbe_enum_case_name")?;
            let (has_fields, payload_ty) = match &v.fields {
                syn::Fields::Unit => (false, None),
                syn::Fields::Unnamed(un) if un.unnamed.len() == 1 => {
                    let f = un.unnamed.first().unwrap();
                    (true, Some(normalize_type(&f.ty)))
                }
                _ => {
                    invalid_variants.push(vname.clone());
                    (true, None)
                }
            };
            variant_payload_tys.insert(vname.clone(), payload_ty);
            variants.push((vname, mapped, has_fields));
        }
        let spec = EnumMappingSpec {
            package: pkg.to_string(),
            enum_name: name.clone(),
            type_path: type_path.clone(),
            variants,
            variant_payload_tys,
            invalid_variants,
        };
        if let Some(prev) = self.enums.get(&name) {
            if prev.type_path != type_path {
                self.ambiguous_enum_names.insert(name.clone());
            }
        }
        self.enums.insert(name, spec.clone());
        self.enums_by_path.insert(type_path, spec);
        Ok(())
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
                    Some((&imp.self_ty, &type_path)),
                )?;

                // Inherent zero-arg `&self` accessors (plus optional #[sbe_path]) for Proxy extraction
                let only_shared_self = m.sig.inputs.len() == 1
                    && matches!(
                        m.sig.inputs.first(),
                        Some(FnArg::Receiver(rec)) if rec.reference.is_some() && rec.mutability.is_none()
                    );
                if imp.trait_.is_none() && only_shared_self {
                    if let ReturnType::Type(_, rty) = &m.sig.output {
                        let (sbe_path, is_self_path) = parse_sbe_path(&m.attrs)?;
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
                .extend(accessors.clone());
            self.domain_accessors
                .entry(type_path)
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
        owner_type: Option<(&Type, &str)>,
    ) -> Result<(), String> {
        let has_domain_factory = extract_string_attr(attrs, "domain_factory");
        let has_value_converter = has_flag_attr(attrs, "value_converter");
        let has_data_view_factory = parse_data_view_factory_attr(attrs)?;
        let receiver_kind = match sig.inputs.first() {
            Some(FnArg::Receiver(rec)) => {
                if rec.reference.is_some() && rec.mutability.is_none() {
                    if owner_type.is_none() {
                        return Err(format!(
                            "unexpected receiver on free function '{qualified_fn}'"
                        ));
                    }
                    true
                } else if has_domain_factory.is_some()
                    || has_value_converter
                    || has_data_view_factory.is_some()
                {
                    return Err(format!(
                        "method '{qualified_fn}' with #[domain_factory]/#[value_converter]/#[data_view_factory] must take shared `&self` or no receiver"
                    ));
                } else {
                    false
                }
            }
            _ => false,
        };
        let owner_type_path = if receiver_kind {
            owner_type.map(|(_, p)| p.to_string())
        } else {
            None
        };

        if let Some(target_msg) = has_domain_factory {
            let raw_output_ty = match &sig.output {
                ReturnType::Type(_, ty) => (**ty).clone(),
                ReturnType::Default => {
                    return Err(format!(
                        "#[domain_factory] function '{qualified_fn}' must have a non-unit return type"
                    ))
                }
            };
            let output_ty = match owner_type {
                Some((owner_ty, _)) => substitute_self_type(&raw_output_ty, owner_ty),
                None => raw_output_ty,
            };
            let params = extract_non_self_params_substituted(sig, owner_type.map(|(t, _)| t))?;
            let kind = match owner_type {
                Some((_, tpath)) => DomainFactoryKind::AssociatedFunction {
                    type_path: tpath.to_string(),
                    fn_name: sig.ident.to_string(),
                },
                None => DomainFactoryKind::FreeFunction(qualified_fn.to_string()),
            };
            let output_ty_path = match (&sig.output, owner_type) {
                (ReturnType::Type(_, ret_ty), Some((_, tpath)))
                    if normalize_type(ret_ty) == "Self" =>
                {
                    Some(tpath.to_string())
                }
                _ => None,
            };
            self.domain_factories.push(DomainFactorySpec {
                package: pkg.to_string(),
                target_sbe_type: target_msg,
                output_ty_str: normalize_type(&output_ty),
                output_ty_path,
                output_ty,
                kind,
                has_self_receiver: receiver_kind,
                owner_type_path: owner_type_path.clone(),
                params,
                accessors: Vec::new(),
            });
        }

        if has_value_converter {
            let non_self: Vec<ParamSpec> =
                extract_non_self_params_substituted(sig, owner_type.map(|(t, _)| t))?;
            if non_self.len() != 1 {
                return Err(format!(
                    "#[value_converter] function '{qualified_fn}' must accept exactly 1 parameter"
                ));
            }
            let raw_output_ty = match &sig.output {
                ReturnType::Type(_, ty) => (**ty).clone(),
                ReturnType::Default => {
                    return Err(format!(
                        "#[value_converter] function '{qualified_fn}' must return a value"
                    ))
                }
            };
            let output_ty = match owner_type {
                Some((owner_ty, _)) => substitute_self_type(&raw_output_ty, owner_ty),
                None => raw_output_ty,
            };
            let input = &non_self[0];
            self.value_converters.push(ValueConverterSpec {
                package: pkg.to_string(),
                fn_path: qualified_fn.to_string(),
                has_self_receiver: receiver_kind,
                owner_type_path: owner_type_path.clone(),
                input_ty_str: input.ty_str.clone(),
                input_ty: input.ty.clone(),
                output_ty_str: normalize_type(&output_ty),
                output_ty,
            });
        }

        if let Some(charset) = has_data_view_factory {
            let non_self = extract_non_self_params_substituted(sig, owner_type.map(|(t, _)| t))?;
            if !non_self.is_empty() {
                return Err(format!(
                    "#[data_view_factory] function '{qualified_fn}' must take zero arguments"
                ));
            }
            let raw_view_ty = match &sig.output {
                ReturnType::Type(_, ty) => (**ty).clone(),
                ReturnType::Default => {
                    return Err(format!(
                        "#[data_view_factory] function '{qualified_fn}' must return the view type"
                    ))
                }
            };
            let view_ty = match owner_type {
                Some((owner_ty, _)) => substitute_self_type(&raw_view_ty, owner_ty),
                None => raw_view_ty,
            };
            self.data_view_factories.push(DataViewFactorySpec {
                package: pkg.to_string(),
                fn_path: qualified_fn.to_string(),
                has_self_receiver: receiver_kind,
                owner_type_path,
                is_struct_default: false,
                borrows_buffer: type_has_lifetime(&view_ty),
                view_ty_str: normalize_type(&view_ty),
                view_ty,
                charset,
            });
        }

        Ok(())
    }
}

fn file_mod_prefix(manifest_dir: &Path, file_path: &Path) -> Vec<String> {
    let Ok(canon_src) = std::fs::canonicalize(manifest_dir.join("src")) else {
        return Vec::new();
    };
    let Ok(canon_file) = std::fs::canonicalize(file_path) else {
        return Vec::new();
    };
    let Ok(rel) = canon_file.strip_prefix(&canon_src) else {
        return Vec::new();
    };
    let mut parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str().map(|x| x.to_string()),
            _ => None,
        })
        .collect();
    if let Some(last) = parts.last_mut() {
        if let Some(stem) = last.strip_suffix(".rs") {
            *last = stem.to_string();
        }
    }
    if parts.as_slice() == ["lib"] || parts.as_slice() == ["main"] {
        return Vec::new();
    }
    if parts.last().map(String::as_str) == Some("mod") {
        parts.pop();
    }
    if parts
        .iter()
        .any(|seg| syn::parse_str::<syn::Ident>(seg).is_err())
    {
        return Vec::new();
    }
    parts
}

fn qualify_path(prefix: &[String], name: &str) -> String {
    if name.starts_with("crate::") || name.starts_with("::") {
        name.to_string()
    } else if prefix.is_empty() {
        format!("crate::{name}")
    } else {
        format!("crate::{}::{name}", prefix.join("::"))
    }
}

fn substitute_self_type(ty: &Type, self_ty: &Type) -> Type {
    match ty {
        Type::Path(tp)
            if tp.qself.is_none()
                && tp.path.leading_colon.is_none()
                && tp.path.segments.len() == 1
                && tp.path.segments[0].ident == "Self" =>
        {
            self_ty.clone()
        }
        Type::Path(tp) => {
            let mut next = tp.clone();
            if let Some(q) = &mut next.qself {
                q.ty = Box::new(substitute_self_type(&q.ty, self_ty));
            }
            for seg in &mut next.path.segments {
                if let PathArguments::AngleBracketed(ab) = &mut seg.arguments {
                    for arg in &mut ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            *inner = substitute_self_type(inner, self_ty);
                        }
                    }
                }
            }
            Type::Path(next)
        }
        Type::Reference(tr) => {
            let mut next = tr.clone();
            next.elem = Box::new(substitute_self_type(&tr.elem, self_ty));
            Type::Reference(next)
        }
        Type::Slice(ts) => {
            let mut next = ts.clone();
            next.elem = Box::new(substitute_self_type(&ts.elem, self_ty));
            Type::Slice(next)
        }
        Type::Array(ta) => {
            let mut next = ta.clone();
            next.elem = Box::new(substitute_self_type(&ta.elem, self_ty));
            Type::Array(next)
        }
        Type::Tuple(tt) => {
            let mut next = tt.clone();
            for elem in &mut next.elems {
                *elem = substitute_self_type(elem, self_ty);
            }
            Type::Tuple(next)
        }
        Type::Paren(tp) => {
            let mut next = tp.clone();
            next.elem = Box::new(substitute_self_type(&tp.elem, self_ty));
            Type::Paren(next)
        }
        Type::Ptr(tp) => {
            let mut next = tp.clone();
            next.elem = Box::new(substitute_self_type(&tp.elem, self_ty));
            Type::Ptr(next)
        }
        other => other.clone(),
    }
}

fn type_has_lifetime(ty: &Type) -> bool {
    match ty {
        Type::Reference(_) => true,
        Type::Path(tp) => tp.path.segments.iter().any(|seg| match &seg.arguments {
            PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                GenericArgument::Lifetime(_) => true,
                GenericArgument::Type(inner) => type_has_lifetime(inner),
                _ => false,
            }),
            _ => false,
        }),
        Type::Slice(ts) => type_has_lifetime(&ts.elem),
        Type::Array(ta) => type_has_lifetime(&ta.elem),
        Type::Tuple(tt) => tt.elems.iter().any(type_has_lifetime),
        Type::Paren(tp) => type_has_lifetime(&tp.elem),
        _ => false,
    }
}

fn sig_to_message_method(sig: &Signature, message_fqn: String) -> Result<MessageMethodSpec, String> {
    let params = extract_non_self_params_substituted(sig, None)?;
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

fn extract_non_self_params_substituted(
    sig: &Signature,
    self_ty: Option<&Type>,
) -> Result<Vec<ParamSpec>, String> {
    let mut out = Vec::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pat_ty) = arg {
            let name = match &*pat_ty.pat {
                Pat::Ident(pi) => pi.ident.to_string(),
                other => other.to_token_stream().to_string(),
            };
            let (sbe_path, is_self_path) = parse_sbe_path(&pat_ty.attrs)?;
            let ty = match self_ty {
                Some(st) => substitute_self_type(&pat_ty.ty, st),
                None => (*pat_ty.ty).clone(),
            };
            out.push(ParamSpec {
                name,
                ty_str: normalize_type(&ty),
                ty,
                sbe_path,
                is_self_path,
            });
        }
    }
    Ok(out)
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

fn collect_rs_files(
    path: &Path,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_SCAN_DIR_DEPTH {
        return Err(format!(
            "scan directory depth exceeds maximum ({MAX_SCAN_DIR_DEPTH}) at {}",
            path.display()
        ));
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("failed to inspect {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.file_type().is_file() {
        if path.extension().is_some_and(|e| e == "rs") {
            if out.len() >= MAX_SCAN_RS_FILES {
                return Err(format!(
                    "Rust source file count exceeds maximum ({MAX_SCAN_RS_FILES})"
                ));
            }
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    if !meta.file_type().is_dir() {
        return Ok(());
    }
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("failed to canonicalize {}: {e}", path.display()))?;
    if !visited_dirs.insert(canon) {
        return Ok(());
    }
    let entries = std::fs::read_dir(path)
        .map_err(|e| format!("failed to scan {}: {e}", path.display()))?;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|e| format!("failed to read directory entry under {}: {e}", path.display()))?;
        let p = entry.path();
        let meta = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("failed to inspect {}: {e}", p.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_rs_files(&p, visited_dirs, out, depth + 1)?;
        } else if meta.file_type().is_file() && p.extension().is_some_and(|e| e == "rs") {
            if out.len() >= MAX_SCAN_RS_FILES {
                return Err(format!(
                    "Rust source file count exceeds maximum ({MAX_SCAN_RS_FILES})"
                ));
            }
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

fn extract_required_string_attr(attrs: &[Attribute], target: &str) -> Result<Option<String>, String> {
    for attr in attrs {
        if attr_name(attr).as_deref() == Some(target) {
            let lit = attr
                .parse_args::<syn::LitStr>()
                .map_err(|e| format!("invalid #[{target}] attribute: {e}"))?;
            let val = lit.value();
            if val.trim().is_empty() {
                return Err(format!("#[{target}] string literal cannot be empty"));
            }
            return Ok(Some(val));
        }
    }
    Ok(None)
}

pub fn parse_sbe_path(attrs: &[Attribute]) -> Result<(Option<String>, bool), String> {
    for attr in attrs {
        if attr_name(attr).as_deref() == Some("sbe_path") {
            if let Ok(lit) = attr.parse_args::<syn::LitStr>() {
                let val = lit.value();
                if val.trim().is_empty() {
                    return Err("#[sbe_path] string literal cannot be empty".to_string());
                }
                if val == "SELF" || val == "SbePath::SELF" {
                    return Ok((None, true));
                }
                return Ok((Some(val), false));
            }
            let ts = attr
                .meta
                .require_list()
                .map(|l| l.tokens.to_string())
                .unwrap_or_default();
            let trimmed = ts.trim();
            if trimmed == "SELF" || trimmed.ends_with("::SELF") {
                return Ok((None, true));
            }
            return Err(format!(
                "invalid #[sbe_path({trimmed})] syntax; expected string literal or SELF"
            ));
        }
    }
    Ok((None, false))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_self_subst_instance_receivers_mod_prefix_and_errors() {
        let tmp = std::env::temp_dir().join(format!("sbe-disc-{}", std::process::id()));
        let sub = tmp.join("src").join("nested");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            sub.join("mod.rs"),
            r#"
            #[sbe_package("dom")]
            pub struct Thing { pub x: i64 }
            impl Thing {
                #[domain_factory("p.ThingMsg")]
                pub fn build(#[sbe_path("x")] v: i64) -> Self { Self { x: v } }
                #[value_converter]
                pub fn cvt(&self, raw: i32) -> i64 { raw as i64 }
            }
            #[data_view_factory(charset = "US-ASCII")]
            pub fn mk_view<'a>() -> sbe_domain_mapper::BorrowedAsciiSliceView<'a> {
                sbe_domain_mapper::BorrowedAsciiSliceView::new()
            }
            "#,
        )
        .unwrap();

        let d = DiscoveredElements::scan_workspace(&tmp, &["src".into()]).unwrap();
        let df = &d.domain_factories[0];
        assert_eq!(df.output_ty_str, "Thing");
        assert_eq!(df.output_ty_path.as_deref(), Some("crate::nested::Thing"));
        let vc = &d.value_converters[0];
        assert!(vc.has_self_receiver);
        assert_eq!(vc.owner_type_path.as_deref(), Some("crate::nested::Thing"));
        let dv = &d.data_view_factories[0];
        assert_eq!(dv.fn_path, "crate::nested::mk_view");
        assert!(dv.borrows_buffer);

        // Malformed #[sbe_path(123)] propagates Err
        std::fs::write(sub.join("mod.rs"), "pub struct Bad { #[sbe_path(123)] pub x: u8 }").unwrap();
        let err = DiscoveredElements::scan_workspace(&tmp, &["src".into()]).unwrap_err();
        assert!(err.contains("sbe_path"), "err={err}");

        // Invalid ParamSpec parameter identifier is rejected cleanly.
        assert!(ParamSpec::from_type_str("fn".into(), "u32".into()).is_none());
        assert!(ParamSpec::from_type_str("bad ident".into(), "u32".into()).is_none());

        // Absolute scan_path escaping manifest_dir is rejected.
        let outside = tmp.parent().unwrap().join(format!("sbe-outside-{}", std::process::id()));
        std::fs::create_dir_all(&outside).unwrap();
        let abs_esc = DiscoveredElements::scan_workspace(
            &tmp,
            &[outside.to_string_lossy().into_owned()],
        )
        .unwrap_err();
        assert!(abs_esc.contains("escapes manifest directory"), "err={abs_esc}");
        let _ = std::fs::remove_dir_all(&outside);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
