use std::path::PathBuf;

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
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
    Expr, ExprArray, FnArg, Item, ItemStruct, ItemTrait, LitBool, LitStr, Meta, Token, Type,
};

fn manifest_dir() -> PathBuf {
    PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()),
    )
}

fn compile_err(msg: &str) -> TokenStream {
    quote! { compile_error!(#msg); }.into()
}

fn extract_use_packages(attrs: &[syn::Attribute], out: &mut Vec<String>) {
    for attr in attrs {
        if attr_name(attr).as_deref() == Some("use_elements_from_package") {
            if let Ok(lit) = attr.parse_args::<LitStr>() {
                out.push(lit.value());
            }
        }
    }
}

fn strip_helper_attrs_from_item(item: &mut Item) {
    match item {
        Item::Fn(f) => {
            for arg in &mut f.sig.inputs {
                if let FnArg::Typed(pt) = arg {
                    pt.attrs.retain(|a| attr_name(a).as_deref() != Some("sbe_path"));
                }
            }
        }
        Item::Impl(imp) => {
            for ii in &mut imp.items {
                if let syn::ImplItem::Fn(m) = ii {
                    m.attrs.retain(|a| {
                        !matches!(
                            attr_name(a).as_deref(),
                            Some("sbe_message" | "domain_factory" | "value_converter" | "data_view_factory" | "sbe_path" | "sbe_package")
                        )
                    });
                    for arg in &mut m.sig.inputs {
                        if let FnArg::Typed(pt) = arg {
                            pt.attrs.retain(|a| attr_name(a).as_deref() != Some("sbe_path"));
                        }
                    }
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &mut tr.items {
                if let syn::TraitItem::Fn(m) = ti {
                    m.attrs.retain(|a| {
                        !matches!(
                            attr_name(a).as_deref(),
                            Some("sbe_message" | "sbe_path" | "sbe_package")
                        )
                    });
                    for arg in &mut m.sig.inputs {
                        if let FnArg::Typed(pt) = arg {
                            pt.attrs.retain(|a| attr_name(a).as_deref() != Some("sbe_path"));
                        }
                    }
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
    extract_use_packages(&item_attrs, &mut use_packages);
    let mut check_field_values_are_in_range = true;
    let mut prevent_buffer_overruns = true;
    let mut resources_dir = "src/main/resources".to_string();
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
                Ok(s) => resources_dir = s,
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

    let root = manifest_dir();
    let registry = match SchemaRegistry::load_from_manifest(&root, &resources_dir, &manifest_file) {
        Ok(r) => r,
        Err(e) => return compile_err(&e),
    };
    let discovered = match DiscoveredElements::scan_workspace(&root, &scan_paths) {
        Ok(d) => d,
        Err(e) => return compile_err(&e),
    };

    let cfg = AdapterConfig {
        trait_name: class_name,
        handler_classes,
        return_ty_str: return_ty.as_ref().map(normalize_type),
        return_ty,
        use_packages,
        check_field_values_are_in_range,
        prevent_buffer_overruns,
        resources_dir,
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
    extract_use_packages(&item_attrs, &mut use_packages);
    let mut check_field_values_are_in_range = true;
    let mut prevent_buffer_overruns = true;
    let mut resources_dir = "src/main/resources".to_string();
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
                Ok(s) => resources_dir = s,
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

    let root = manifest_dir();
    let registry = match SchemaRegistry::load_from_manifest(&root, &resources_dir, &manifest_file) {
        Ok(r) => r,
        Err(e) => return compile_err(&e),
    };
    let discovered = match DiscoveredElements::scan_workspace(&root, &scan_paths) {
        Ok(d) => d,
        Err(e) => return compile_err(&e),
    };

    let cfg = ProxyConfig {
        trait_name: class_name,
        target_classes,
        offer_strategy,
        use_packages,
        check_field_values_are_in_range,
        prevent_buffer_overruns,
        resources_dir,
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
    match syn::parse::<Item>(item.clone()) {
        Ok(mut it) => {
            strip_helper_attrs_from_item(&mut it);
            quote!(#it).into()
        }
        Err(_) => item,
    }
}

#[proc_macro_attribute]
pub fn sbe_message(_attr: TokenStream, item: TokenStream) -> TokenStream {
    match syn::parse::<Item>(item.clone()) {
        Ok(mut it) => {
            strip_helper_attrs_from_item(&mut it);
            quote!(#it).into()
        }
        Err(_) => item,
    }
}

#[proc_macro_attribute]
pub fn domain_factory(_attr: TokenStream, item: TokenStream) -> TokenStream {
    match syn::parse::<Item>(item.clone()) {
        Ok(mut it) => {
            strip_helper_attrs_from_item(&mut it);
            quote!(#it).into()
        }
        Err(_) => item,
    }
}

#[proc_macro_attribute]
pub fn value_converter(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

#[proc_macro_attribute]
pub fn data_view_factory(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

#[proc_macro_attribute]
pub fn sbe_path(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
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
    let _ = (parse_sbe_path, format_ident!("SbeDomain"), TokenStream2::new());
    let _ = input;
    TokenStream::new()
}
