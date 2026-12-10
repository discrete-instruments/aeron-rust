use std::path::PathBuf;

use proc_macro::TokenStream;
use quote::quote;
use sbe_domain_mapper_core::discovery::{
    attr_name, normalize_type, parse_sbe_path, DiscoveredElements,
};
use sbe_domain_mapper_core::mapper::{
    plan_adapter, plan_proxy, AdapterConfig, OfferStrategy, ProxyConfig,
};
use sbe_domain_mapper_core::schema::SchemaRegistry;
use sbe_domain_mapper_core::{emit_adapter_trait, emit_file_watches, emit_proxy_trait};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::{
    Data, DeriveInput, Expr, ExprArray, FnArg, Item, ItemStruct, ItemTrait, LitBool, LitStr, Meta,
    Token, Type,
};

fn manifest_dir() -> PathBuf {
    PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()),
    )
}

fn compile_err(msg: &str) -> TokenStream {
    quote! { compile_error!(#msg); }.into()
}

fn extract_use_packages(
    attrs: &[syn::Attribute],
    out: &mut Vec<String>,
) -> Result<(), syn::Error> {
    for attr in attrs {
        if attr_name(attr).as_deref() == Some("use_elements_from_package") {
            let lit = attr.parse_args::<LitStr>()?;
            out.push(lit.value());
        }
    }
    Ok(())
}

fn strip_helper_attrs_from_sig(sig: &mut syn::Signature) {
    for arg in &mut sig.inputs {
        if let FnArg::Typed(pt) = arg {
            pt.attrs
                .retain(|a| attr_name(a).as_deref() != Some("sbe_path"));
        }
    }
}

fn strip_helper_attrs_from_fn_attrs(attrs: &mut Vec<syn::Attribute>) {
    attrs.retain(|a| {
        !matches!(
            attr_name(a).as_deref(),
            Some(
                "sbe_message"
                    | "domain_factory"
                    | "value_converter"
                    | "data_view_factory"
                    | "sbe_path"
                    | "sbe_package"
            )
        )
    });
}

fn strip_helper_attrs_from_item(item: &mut Item) {
    match item {
        Item::Fn(f) => {
            strip_helper_attrs_from_sig(&mut f.sig);
        }
        Item::Impl(imp) => {
            for ii in &mut imp.items {
                if let syn::ImplItem::Fn(m) = ii {
                    strip_helper_attrs_from_fn_attrs(&mut m.attrs);
                    strip_helper_attrs_from_sig(&mut m.sig);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &mut tr.items {
                if let syn::TraitItem::Fn(m) = ti {
                    strip_helper_attrs_from_fn_attrs(&mut m.attrs);
                    strip_helper_attrs_from_sig(&mut m.sig);
                }
            }
        }
        Item::Struct(st) => {
            for field in &mut st.fields {
                field
                    .attrs
                    .retain(|a| attr_name(a).as_deref() != Some("sbe_path"));
            }
        }
        Item::Enum(en) => {
            for v in &mut en.variants {
                v.attrs
                    .retain(|a| attr_name(a).as_deref() != Some("sbe_enum_case_name"));
            }
        }
        Item::Mod(m) => {
            if let Some((_, items)) = &mut m.content {
                for inner in items {
                    strip_helper_attrs_from_item(inner);
                }
            }
        }
        _ => {}
    }
}

fn strip_helper_attrs_any(item: TokenStream) -> TokenStream {
    if let Ok(mut it) = syn::parse::<Item>(item.clone()) {
        strip_helper_attrs_from_item(&mut it);
        return quote!(#it).into();
    }
    if let Ok(mut m) = syn::parse::<syn::ImplItemFn>(item.clone()) {
        strip_helper_attrs_from_fn_attrs(&mut m.attrs);
        strip_helper_attrs_from_sig(&mut m.sig);
        return quote!(#m).into();
    }
    if let Ok(mut m) = syn::parse::<syn::TraitItemFn>(item.clone()) {
        strip_helper_attrs_from_fn_attrs(&mut m.attrs);
        strip_helper_attrs_from_sig(&mut m.sig);
        return quote!(#m).into();
    }
    item
}

fn parse_lit_str(expr: &Expr, key: &str) -> Result<String, String> {
    if let Expr::Lit(el) = expr {
        if let syn::Lit::Str(ls) = &el.lit {
            return Ok(ls.value());
        }
    }
    Err(format!("expected string literal for `{key}`"))
}

fn parse_lit_bool(expr: &Expr, key: &str) -> Result<bool, String> {
    if let Expr::Lit(el) = expr {
        if let syn::Lit::Bool(LitBool { value, .. }) = &el.lit {
            return Ok(*value);
        }
    }
    Err(format!("expected boolean literal for `{key}`"))
}

fn parse_string_list(expr: &Expr) -> Result<Vec<String>, String> {
    if let Expr::Array(ExprArray { elems, .. }) = expr {
        let mut out = Vec::new();
        for elem in elems {
            match elem {
                Expr::Path(ep) => out.push(
                    ep.path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect::<Vec<_>>()
                        .join("::"),
                ),
                Expr::Lit(el) => {
                    if let syn::Lit::Str(ls) = &el.lit {
                        out.push(ls.value());
                    } else {
                        return Err("expected identifier or string literal in array".into());
                    }
                }
                _ => return Err("expected identifier or string literal in array".into()),
            }
        }
        Ok(out)
    } else {
        Err("expected bracketed list `[...]`".into())
    }
}

fn resolve_and_load_registry(
    resources_dir: Option<String>,
    resources_dirs: Option<Vec<String>>,
    manifest_file: &str,
    scan_paths: &[String],
) -> std::result::Result<(String, SchemaRegistry, DiscoveredElements), TokenStream> {
    let resolved_dirs = match (resources_dir, resources_dirs) {
        (Some(_), Some(_)) => {
            return Err(compile_err(
                "specify either `resources_dir` or `resources_dirs`, not both",
            ));
        }
        (None, Some(dirs)) => {
            if dirs.is_empty() {
                return Err(compile_err("`resources_dirs` cannot be empty"));
            }
            dirs
        }
        (Some(d), None) => vec![d],
        (None, None) => vec!["src/main/resources".to_string()],
    };
    let primary_resources_dir = resolved_dirs[0].clone();
    let root = manifest_dir();
    let registry =
        SchemaRegistry::load_from_manifests(&root, &resolved_dirs, manifest_file)
            .map_err(|e| compile_err(&e))?;
    let discovered =
        DiscoveredElements::scan_workspace(&root, scan_paths).map_err(|e| compile_err(&e))?;
    Ok((primary_resources_dir, registry, discovered))
}

fn reject_attrs(attrs: &[syn::Attribute], names: &[&str], msg: &str) -> Option<TokenStream> {
    attrs
        .iter()
        .find(|a| attr_name(a).as_deref().is_some_and(|n| names.contains(&n)))
        .map(|attr| syn::Error::new_spanned(attr, msg).to_compile_error().into())
}

fn validate_non_empty_str_attr(
    attrs: &[syn::Attribute],
    attr: &str,
    msg: &str,
) -> Option<TokenStream> {
    for a in attrs {
        if attr_name(a).as_deref() == Some(attr) {
            match a.parse_args::<LitStr>() {
                Ok(lit) if !lit.value().trim().is_empty() => {}
                Ok(lit) => return Some(syn::Error::new_spanned(lit, msg).to_compile_error().into()),
                Err(e) => return Some(e.to_compile_error().into()),
            }
        }
    }
    None
}

#[proc_macro_attribute]
pub fn generate_adapter_base(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = match Punctuated::<Meta, Token![,]>::parse_terminated.parse(attr) {
        Ok(a) => a,
        Err(e) => return e.to_compile_error().into(),
    };
    let parsed_item: Item = match syn::parse(item) {
        Ok(i) => i,
        Err(e) => return e.to_compile_error().into(),
    };

    let (default_name, item_attrs) = match &parsed_item {
        Item::Struct(ItemStruct { ident, attrs, .. }) => (ident.to_string(), attrs.clone()),
        Item::Trait(ItemTrait { ident, attrs, .. }) => (ident.to_string(), attrs.clone()),
        _ => return compile_err("#[generate_adapter_base] must be applied to a struct or trait"),
    };

    let mut class_name = format!(
        "{}Base",
        sbe_domain_mapper_core::mapper::strip_raw_prefix(&default_name)
    );
    let mut handler_classes = Vec::new();
    let mut return_ty: Option<Type> = None;
    let mut use_packages = Vec::new();
    if let Err(e) = extract_use_packages(&item_attrs, &mut use_packages) {
        return e.to_compile_error().into();
    }
    let mut check_field_values_are_in_range = true;
    let mut prevent_buffer_overruns = true;
    let mut resources_dir: Option<String> = None;
    let mut resources_dirs: Option<Vec<String>> = None;
    let mut manifest_file = "sbe-schema-manifest.txt".to_string();
    let mut scan_paths = Vec::new();

    for meta in args {
        let Meta::NameValue(nv) = meta else {
            return compile_err("expected `key = value` inside #[generate_adapter_base]");
        };
        let key = nv
            .path
            .get_ident()
            .map(|i| i.to_string())
            .unwrap_or_default();
        match key.as_str() {
            "class_name" | "trait_name" => match parse_lit_str(&nv.value, &key) {
                Ok(s) => class_name = s,
                Err(e) => return compile_err(&e),
            },
            "handler_classes" => match parse_string_list(&nv.value) {
                Ok(v) => handler_classes = v,
                Err(e) => return compile_err(&e),
            },
            "return_type" => {
                let s = quote::ToTokens::to_token_stream(&nv.value).to_string();
                let clean = if let Expr::Lit(el) = &nv.value {
                    if let syn::Lit::Str(ls) = &el.lit {
                        ls.value()
                    } else {
                        return compile_err("expected type or string literal for `return_type`");
                    }
                } else {
                    s
                };
                match syn::parse_str::<Type>(&clean) {
                    Ok(t) => return_ty = Some(t),
                    Err(e) => return compile_err(&format!("invalid return_type '{clean}': {e}")),
                }
            }
            "use_elements_from_package" => match parse_string_list(&nv.value) {
                Ok(v) => use_packages.extend(v),
                Err(e) => return compile_err(&e),
            },
            "check_field_values_are_in_range" => match parse_lit_bool(&nv.value, &key) {
                Ok(b) => check_field_values_are_in_range = b,
                Err(e) => return compile_err(&e),
            },
            "prevent_buffer_overruns" => match parse_lit_bool(&nv.value, &key) {
                Ok(b) => prevent_buffer_overruns = b,
                Err(e) => return compile_err(&e),
            },
            "resources_dir" => match parse_lit_str(&nv.value, &key) {
                Ok(s) => resources_dir = Some(s),
                Err(e) => return compile_err(&e),
            },
            "resources_dirs" => match parse_string_list(&nv.value) {
                Ok(v) => resources_dirs = Some(v),
                Err(e) => return compile_err(&e),
            },
            "manifest" => match parse_lit_str(&nv.value, &key) {
                Ok(s) => manifest_file = s,
                Err(e) => return compile_err(&e),
            },
            "scan_paths" => match parse_string_list(&nv.value) {
                Ok(v) => scan_paths = v,
                Err(e) => return compile_err(&e),
            },
            other => return compile_err(&format!("unknown adapter attribute '{other}'")),
        }
    }

    let (primary_resources_dir, registry, discovered) = match resolve_and_load_registry(
        resources_dir,
        resources_dirs,
        &manifest_file,
        &scan_paths,
    ) {
        Ok(loaded) => loaded,
        Err(err) => return err,
    };

    let cfg = AdapterConfig {
        trait_name: class_name,
        handler_classes,
        return_ty_str: return_ty.as_ref().map(normalize_type),
        return_ty,
        use_packages,
        check_field_values_are_in_range,
        prevent_buffer_overruns,
        resources_dir: primary_resources_dir,
        manifest_file,
        scan_paths,
    };

    let plan = match plan_adapter(cfg, &registry, &discovered) {
        Ok(p) => p,
        Err(e) => return compile_err(&e),
    };

    let watches = emit_file_watches(&registry.watched_files);
    let src_watches = emit_file_watches(&discovered.watched_files);
    let trait_tokens = emit_adapter_trait(&plan);

    let mut clean_item = parsed_item;
    if let Item::Struct(st) = &mut clean_item {
        st.attrs
            .retain(|a| attr_name(a).as_deref() != Some("use_elements_from_package"));
    } else if let Item::Trait(tr) = &mut clean_item {
        tr.attrs
            .retain(|a| attr_name(a).as_deref() != Some("use_elements_from_package"));
    }

    quote! {
        #clean_item
        #watches
        #src_watches
        #trait_tokens
    }
    .into()
}

#[proc_macro_attribute]
pub fn generate_proxy_base(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = match Punctuated::<Meta, Token![,]>::parse_terminated.parse(attr) {
        Ok(a) => a,
        Err(e) => return e.to_compile_error().into(),
    };
    let parsed_item: Item = match syn::parse(item) {
        Ok(i) => i,
        Err(e) => return e.to_compile_error().into(),
    };

    let (default_name, item_attrs) = match &parsed_item {
        Item::Struct(ItemStruct { ident, attrs, .. }) => (ident.to_string(), attrs.clone()),
        Item::Trait(ItemTrait { ident, attrs, .. }) => (ident.to_string(), attrs.clone()),
        _ => return compile_err("#[generate_proxy_base] must be applied to a struct or trait"),
    };

    let mut class_name = format!(
        "{}Base",
        sbe_domain_mapper_core::mapper::strip_raw_prefix(&default_name)
    );
    let mut target_classes = Vec::new();
    let mut offer_strategy = OfferStrategy::Offer;
    let mut use_packages = Vec::new();
    if let Err(e) = extract_use_packages(&item_attrs, &mut use_packages) {
        return e.to_compile_error().into();
    }
    let mut check_field_values_are_in_range = true;
    let mut prevent_buffer_overruns = true;
    let mut resources_dir: Option<String> = None;
    let mut resources_dirs: Option<Vec<String>> = None;
    let mut manifest_file = "sbe-schema-manifest.txt".to_string();
    let mut scan_paths = Vec::new();

    for meta in args {
        let Meta::NameValue(nv) = meta else {
            return compile_err("expected `key = value` inside #[generate_proxy_base]");
        };
        let key = nv
            .path
            .get_ident()
            .map(|i| i.to_string())
            .unwrap_or_default();
        match key.as_str() {
            "class_name" | "trait_name" => match parse_lit_str(&nv.value, &key) {
                Ok(s) => class_name = s,
                Err(e) => return compile_err(&e),
            },
            "target_classes" => match parse_string_list(&nv.value) {
                Ok(v) => target_classes = v,
                Err(e) => return compile_err(&e),
            },
            "offer_strategy" | "proxy_offer_strategy" => {
                let raw = quote::ToTokens::to_token_stream(&nv.value).to_string();
                let norm = raw.trim_matches('"').to_ascii_lowercase();
                if norm.ends_with("tryclaim") || norm.ends_with("try_claim") {
                    offer_strategy = OfferStrategy::TryClaim;
                } else if norm.ends_with("offer") {
                    offer_strategy = OfferStrategy::Offer;
                } else {
                    return compile_err(&format!("unknown offer_strategy '{raw}'"));
                }
            }
            "use_elements_from_package" => match parse_string_list(&nv.value) {
                Ok(v) => use_packages.extend(v),
                Err(e) => return compile_err(&e),
            },
            "check_field_values_are_in_range" => match parse_lit_bool(&nv.value, &key) {
                Ok(b) => check_field_values_are_in_range = b,
                Err(e) => return compile_err(&e),
            },
            "prevent_buffer_overruns" => match parse_lit_bool(&nv.value, &key) {
                Ok(b) => prevent_buffer_overruns = b,
                Err(e) => return compile_err(&e),
            },
            "resources_dir" => match parse_lit_str(&nv.value, &key) {
                Ok(s) => resources_dir = Some(s),
                Err(e) => return compile_err(&e),
            },
            "resources_dirs" => match parse_string_list(&nv.value) {
                Ok(v) => resources_dirs = Some(v),
                Err(e) => return compile_err(&e),
            },
            "manifest" => match parse_lit_str(&nv.value, &key) {
                Ok(s) => manifest_file = s,
                Err(e) => return compile_err(&e),
            },
            "scan_paths" => match parse_string_list(&nv.value) {
                Ok(v) => scan_paths = v,
                Err(e) => return compile_err(&e),
            },
            other => return compile_err(&format!("unknown proxy attribute '{other}'")),
        }
    }

    let (primary_resources_dir, registry, discovered) = match resolve_and_load_registry(
        resources_dir,
        resources_dirs,
        &manifest_file,
        &scan_paths,
    ) {
        Ok(loaded) => loaded,
        Err(err) => return err,
    };

    let cfg = ProxyConfig {
        trait_name: class_name,
        target_classes,
        offer_strategy,
        use_packages,
        check_field_values_are_in_range,
        prevent_buffer_overruns,
        resources_dir: primary_resources_dir,
        manifest_file,
        scan_paths,
    };

    let plan = match plan_proxy(cfg, &registry, &discovered) {
        Ok(p) => p,
        Err(e) => return compile_err(&e),
    };

    let watches = emit_file_watches(&registry.watched_files);
    let src_watches = emit_file_watches(&discovered.watched_files);
    let trait_tokens = emit_proxy_trait(&plan, &discovered);

    let mut clean_item = parsed_item;
    if let Item::Struct(st) = &mut clean_item {
        st.attrs
            .retain(|a| attr_name(a).as_deref() != Some("use_elements_from_package"));
    } else if let Item::Trait(tr) = &mut clean_item {
        tr.attrs
            .retain(|a| attr_name(a).as_deref() != Some("use_elements_from_package"));
    }

    quote! {
        #clean_item
        #watches
        #src_watches
        #trait_tokens
    }
    .into()
}

#[proc_macro_attribute]
pub fn sbe_package(_attr: TokenStream, item: TokenStream) -> TokenStream {
    strip_helper_attrs_any(item)
}

#[proc_macro_attribute]
pub fn sbe_message(_attr: TokenStream, item: TokenStream) -> TokenStream {
    strip_helper_attrs_any(item)
}

#[proc_macro_attribute]
pub fn domain_factory(_attr: TokenStream, item: TokenStream) -> TokenStream {
    strip_helper_attrs_any(item)
}

#[proc_macro_attribute]
pub fn value_converter(_attr: TokenStream, item: TokenStream) -> TokenStream {
    strip_helper_attrs_any(item)
}

#[proc_macro_attribute]
pub fn data_view_factory(_attr: TokenStream, item: TokenStream) -> TokenStream {
    strip_helper_attrs_any(item)
}

#[proc_macro_attribute]
pub fn sbe_path(attr: TokenStream, item: TokenStream) -> TokenStream {
    let ts_str = attr.to_string();
    let trimmed = ts_str.trim();
    if trimmed.is_empty() {
        return compile_err("#[sbe_path] requires a string literal or `SELF`");
    }
    if !(trimmed == "SELF" || trimmed.ends_with("::SELF")) {
        match syn::parse::<LitStr>(attr) {
            Ok(lit) if !lit.value().trim().is_empty() => {}
            Ok(_) => return compile_err("#[sbe_path] string literal cannot be empty"),
            Err(e) => return e.to_compile_error().into(),
        }
    }
    strip_helper_attrs_any(item)
}

#[proc_macro_attribute]
pub fn sbe_enum_case_name(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

#[proc_macro_attribute]
pub fn use_elements_from_package(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

#[proc_macro_derive(SbeDomain, attributes(sbe_path, sbe_enum_case_name, domain_factory))]
pub fn derive_sbe_domain(input: TokenStream) -> TokenStream {
    let di: DeriveInput = match syn::parse(input) {
        Ok(d) => d,
        Err(e) => return e.to_compile_error().into(),
    };
    match &di.data {
        Data::Union(u) => syn::Error::new_spanned(
            u.union_token,
            "#[derive(SbeDomain)] only supports structs and enums",
        )
        .to_compile_error()
        .into(),
        Data::Struct(ds) => {
            if let Some(err) = reject_attrs(
                &di.attrs,
                &["sbe_enum_case_name"],
                "#[sbe_enum_case_name] is only valid on enum variants",
            )
            .or_else(|| {
                validate_non_empty_str_attr(
                    &di.attrs,
                    "domain_factory",
                    "#[domain_factory] target type cannot be empty",
                )
            }) {
                return err;
            }
            for field in &ds.fields {
                if let Some(err) = reject_attrs(
                    &field.attrs,
                    &["sbe_enum_case_name"],
                    "#[sbe_enum_case_name] is only valid on enum variants",
                ) {
                    return err;
                }
                if let Err(msg) = parse_sbe_path(&field.attrs) {
                    return compile_err(&msg);
                }
            }
            TokenStream::new()
        }
        Data::Enum(de) => {
            if let Some(err) = reject_attrs(
                &di.attrs,
                &["domain_factory", "sbe_path"],
                "#[domain_factory] and #[sbe_path] are not valid on enums",
            ) {
                return err;
            }
            for variant in &de.variants {
                if let Some(err) = reject_attrs(
                    &variant.attrs,
                    &["sbe_path"],
                    "#[sbe_path] is not valid on enum variants",
                )
                .or_else(|| {
                    validate_non_empty_str_attr(
                        &variant.attrs,
                        "sbe_enum_case_name",
                        "#[sbe_enum_case_name] string cannot be empty",
                    )
                }) {
                    return err;
                }
            }
            TokenStream::new()
        }
    }
}
