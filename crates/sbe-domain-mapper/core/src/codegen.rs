use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::Type;

use crate::discovery::{DiscoveredElements, DomainFactoryKind};
use crate::mapper::{
    normalize_ident, strip_get_prefix, strip_ref_prefix, to_snake_case, AdapterPlan, BoundLeaf,
    BoundParam, OfferStrategy, ProxyPlan,
};
use crate::schema::{ByteOrder, DataField, Presence, PrimitiveKind, PrimitiveTypeDef};

fn has_repeating_group_binding(bindings: &[BoundParam]) -> bool {
    bindings.iter().any(|b| match &b.binding {
        BoundLeaf::RepeatingGroup { .. } => true,
        BoundLeaf::CompositeFactory { bindings, .. }
        | BoundLeaf::SelfMessageFactory { bindings, .. } => has_repeating_group_binding(bindings),
        _ => false,
    })
}

fn emit_predecode_groups(
    msg_snake: &str,
    bindings: &[BoundParam],
    next_tmp: &mut usize,
    pre_stmts: &mut Vec<TokenStream>,
    grp_vars: &mut BTreeMap<String, syn::Ident>,
) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::RepeatingGroup { group_name, .. } => {
                if !grp_vars.contains_key(group_name) {
                    let id = *next_tmp;
                    *next_tmp += 1;
                    let fn_ident =
                        format_ident!("map_{}_{}", msg_snake, to_snake_case(group_name));
                    let var_ident =
                        format_ident!("__grp_{id}_{}", to_snake_case(group_name));
                    pre_stmts.push(quote! {
                        let #var_ident = self.#fn_ident(msg_slice, &mut cursor);
                    });
                    grp_vars.insert(group_name.clone(), var_ident);
                }
            }
            BoundLeaf::CompositeFactory { bindings, .. }
            | BoundLeaf::SelfMessageFactory { bindings, .. } => {
                emit_predecode_groups(msg_snake, bindings, next_tmp, pre_stmts, grp_vars);
            }
            _ => {}
        }
    }
}

fn var_data_len_max(kind: PrimitiveKind) -> usize {
    match kind {
        PrimitiveKind::Char | PrimitiveKind::Int8 => i8::MAX as usize,
        PrimitiveKind::Uint8 => u8::MAX as usize,
        PrimitiveKind::Int16 => i16::MAX as usize,
        PrimitiveKind::Uint16 => u16::MAX as usize,
        PrimitiveKind::Int32 => i32::MAX as usize,
        PrimitiveKind::Uint32 => u32::MAX as usize,
        PrimitiveKind::Int64 => i64::MAX as usize,
        PrimitiveKind::Uint64 | PrimitiveKind::Float | PrimitiveKind::Double => usize::MAX,
    }
}

pub fn emit_file_watches(files: &[PathBuf]) -> TokenStream {
    let items = files.iter().map(|p| {
        let p_str = p.to_string_lossy().to_string();
        quote! {
            const _: &[u8] = include_bytes!(#p_str);
        }
    });
    quote! { #(#items)* }
}

pub fn emit_adapter_trait(plan: &AdapterPlan) -> TokenStream {
    let trait_ident = format_ident!("{}", plan.config.trait_name);
    let ret_ty: Type = plan
        .config
        .return_ty
        .clone()
        .unwrap_or_else(|| syn::parse_str("()").unwrap());
    let prevent_overruns = plan.config.prevent_buffer_overruns;
    let check_ranges = plan.config.check_field_values_are_in_range;

    let mut required_methods = Vec::new();
    for (h_ty, h_snake) in &plan.handlers {
        let h_ty_parsed: Type = syn::parse_str(h_ty).unwrap();
        let accessor = format_ident!("handler_{}", h_snake);
        required_methods.push(quote! {
            fn #accessor(&mut self) -> &mut #h_ty_parsed;
        });
    }

    if plan.needs_default_result {
        required_methods.push(quote! {
            fn default_result(&mut self) -> #ret_ty;
        });
    }
    for (idx, (_, h_ret_ty)) in plan.return_mappers.iter().enumerate() {
        let map_fn = if idx == 0 {
            format_ident!("map_handler_result")
        } else {
            format_ident!("map_handler_result_{idx}")
        };
        required_methods.push(quote! {
            fn #map_fn(&mut self, handler_result: #h_ret_ty) -> #ret_ty;
        });
    }

    for (enum_name, (edef, _espec, _)) in &plan.used_enums {
        let snake = to_snake_case(enum_name);
        let null_fn = format_ident!("map_{}_null_val", snake);
        let unk_fn = format_ident!("map_{}_unknown", snake);
        let ety: Type = syn::parse_str(enum_name).unwrap();
        let prim_ty: Type = syn::parse_str(edef.encoding.rust_ident()).unwrap();
        required_methods.push(quote! {
            fn #null_fn(&mut self) -> #ety;
            fn #unk_fn(&mut self, raw: #prim_ty) -> #ety;
        });
    }

    let mut emitted_aux = BTreeSet::new();
    let mut match_arms = Vec::new();

    for mapped in &plan.messages {
        let schema_id = mapped.schema.schema_id;
        let template_id = mapped.schema.id;
        let byte_order = mapped.schema.byte_order;
        let msg_snake = to_snake_case(&mapped.method.method_name);
        let h_snake = to_snake_case(&mapped.handler_type_name);
        let accessor = format_ident!("handler_{}", h_snake);
        let handler_method = format_ident!("{}", mapped.method.method_name);

        collect_adapter_required_methods(
            &msg_snake,
            &mapped.bindings,
            &mut emitted_aux,
            &mut required_methods,
        );

        let mut next_tmp = 0usize;
        let mut grp_vars: BTreeMap<String, syn::Ident> = BTreeMap::new();
        let mut decode_stmts = Vec::new();
        // Cursor starts at start of var-length section (after header + acting_block_length)
        decode_stmts.push(quote! {
            let mut cursor: usize = ::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + (header.block_length as usize);
        });
        if prevent_overruns {
            decode_stmts.push(quote! {
                if cursor > msg_slice.len() {
                    return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                }
            });
        }

        // Decode repeating groups before var-data in SBE schema wire order.
        emit_predecode_groups(
            &msg_snake,
            &mapped.bindings,
            &mut next_tmp,
            &mut decode_stmts,
            &mut grp_vars,
        );

        let mut var_data_stmts = Vec::new();
        for (idx, df) in mapped.schema.data_fields.iter().enumerate() {
            let len_var = format_ident!("__var_data_{idx}_len");
            let slice_var = format_ident!("__var_data_{idx}_slice");
            let read_len_expr =
                emit_read_prim_expr(df.length_type, byte_order, quote!(msg_slice), quote!(cursor));
            let len_size = df.length_type.byte_len();
            let check_len = if prevent_overruns {
                quote! {
                    if cursor.checked_add(#len_size).is_none_or(|__end| __end > msg_slice.len()) {
                        return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                    }
                }
            } else {
                quote!()
            };
            let check_payload = if prevent_overruns {
                quote! {
                    if cursor.checked_add(#len_var).is_none_or(|__end| __end > msg_slice.len()) {
                        return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                    }
                }
            } else {
                quote!()
            };
            let decode_vd = quote! {
                #check_len
                let #len_var: usize = (#read_len_expr) as usize;
                cursor += #len_size;
                #check_payload
                let __vd_s: &[u8] = &msg_slice[cursor..cursor + #len_var];
                cursor += #len_var;
                __vd_s
            };
            if df.since_version > 0 {
                let sv = df.since_version;
                var_data_stmts.push(quote! {
                    let #slice_var: &[u8] = if header.version < #sv {
                        &[]
                    } else {
                        #decode_vd
                    };
                });
            } else {
                var_data_stmts.push(quote! {
                    let #slice_var: &[u8] = { #decode_vd };
                });
            }
        }
        decode_stmts.extend(var_data_stmts);

        let mut call_args = Vec::new();
        for (pidx, bp) in mapped.bindings.iter().enumerate() {
            let var_ident = format_ident!("__arg_{pidx}_{}", to_snake_case(&bp.param_name));
            let expr = emit_decode_binding(
                &msg_snake,
                bp,
                check_ranges,
                prevent_overruns,
                &mut next_tmp,
                &grp_vars,
                &mut decode_stmts,
            );
            decode_stmts.push(quote! { let #var_ident = #expr; });
            call_args.push(quote! { #var_ident });
        }

        let dispatch = if mapped.needs_return_mapper {
            let h_ret = mapped
                .method
                .return_ty_str
                .as_deref()
                .unwrap_or("()");
            let idx = plan
                .return_mappers
                .iter()
                .position(|(s, _)| s == h_ret)
                .unwrap_or(0);
            let map_fn = if idx == 0 {
                format_ident!("map_handler_result")
            } else {
                format_ident!("map_handler_result_{idx}")
            };
            quote! {
                let __h_res = self.#accessor().#handler_method(#(#call_args),*);
                ::core::result::Result::Ok(self.#map_fn(__h_res))
            }
        } else {
            quote! {
                ::core::result::Result::Ok(self.#accessor().#handler_method(#(#call_args),*))
            }
        };

        match_arms.push(quote! {
            (#schema_id, #template_id) => {
                #(#decode_stmts)*
                #dispatch
            }
        });
    }

    let default_arm = if plan.needs_default_result {
        quote! { _ => ::core::result::Result::Ok(self.default_result()), }
    } else {
        quote! { _ => ::core::result::Result::Ok(()), }
    };

    let overrun_header_check = if prevent_overruns {
        quote! {
            if offset.checked_add(length).is_none_or(|__end| __end > buffer.len()) || length < ::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH {
                return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
            }
        }
    } else {
        quote!()
    };

    let all_be = !plan.messages.is_empty()
        && plan
            .messages
            .iter()
            .all(|m| m.schema.byte_order == ByteOrder::BigEndian);
    let header_decode = if all_be {
        quote!(::sbe_domain_mapper::SbeMessageHeader::decode_be(msg_slice)?)
    } else {
        quote!(::sbe_domain_mapper::SbeMessageHeader::decode_le(msg_slice)?)
    };

    quote! {
        pub trait #trait_ident {
            #(#required_methods)*

            fn on_fragment(
                &mut self,
                buffer: &[u8],
                offset: usize,
                length: usize,
            ) -> ::core::result::Result<#ret_ty, ::sbe_domain_mapper::SbeError> {
                #overrun_header_check
                let msg_slice = &buffer[offset..offset + length];
                let header = #header_decode;
                match (header.schema_id, header.template_id) {
                    #(#match_arms)*
                    #default_arm
                }
            }
        }
    }
}

fn collect_adapter_required_methods(
    msg_snake: &str,
    bindings: &[BoundParam],
    emitted_aux: &mut BTreeSet<String>,
    required_methods: &mut Vec<TokenStream>,
) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::RepeatingGroup {
                group_name,
                target_ty,
            } => {
                let fn_name = format!("map_{}_{}", msg_snake, to_snake_case(group_name));
                if emitted_aux.insert(fn_name.clone()) {
                    let fn_ident = format_ident!("{fn_name}");
                    required_methods.push(quote! {
                        fn #fn_ident(&mut self, msg_slice: &[u8], cursor: &mut usize) -> #target_ty;
                    });
                }
            }
            BoundLeaf::Unmapped {
                param_name,
                target_ty,
            } => {
                let fn_name = format!("supply_{}_{}", msg_snake, to_snake_case(param_name));
                if emitted_aux.insert(fn_name.clone()) {
                    let fn_ident = format_ident!("{fn_name}");
                    required_methods.push(quote! {
                        fn #fn_ident(&mut self, msg_slice: &[u8], block_offset: usize) -> #target_ty;
                    });
                }
            }
            BoundLeaf::CompositeFactory { bindings: sub, .. }
            | BoundLeaf::SelfMessageFactory { bindings: sub, .. } => {
                collect_adapter_required_methods(msg_snake, sub, emitted_aux, required_methods);
            }
            _ => {}
        }
    }
}

fn emit_decode_binding(
    msg_snake: &str,
    bp: &BoundParam,
    check_ranges: bool,
    prevent_overruns: bool,
    next_tmp: &mut usize,
    grp_vars: &BTreeMap<String, syn::Ident>,
    stmts: &mut Vec<TokenStream>,
) -> TokenStream {
    match &bp.binding {
        BoundLeaf::PrimitiveBlock {
            offset,
            since_version,
            def,
            byte_order,
            converter_fn,
            ..
        } => {
            let abs_off = quote!(::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + #offset);
            let read_expr = emit_decode_primitive(*since_version, def, *byte_order, abs_off, check_ranges, prevent_overruns);
            if let Some(conv) = converter_fn {
                let conv_path: syn::Path = syn::parse_str(conv).unwrap();
                quote! { #conv_path(#read_expr) }
            } else {
                read_expr
            }
        }
        BoundLeaf::FixedArray {
            offset,
            since_version,
            def,
            byte_order,
            as_string,
            as_owned_string,
            as_owned_vec,
            view_factory,
            converter_fn,
            ..
        } => {
            let abs_off = quote!(::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + #offset);
            let total_len = def.byte_len();
            let raw_expr = emit_decode_fixed_bytes(*since_version, total_len, abs_off, prevent_overruns, *byte_order);
            if let Some(vf) = view_factory {
                let view_fn: syn::Path = syn::parse_str(&vf.fn_path).unwrap();
                let ctor = if vf.is_struct_default {
                    quote!(#view_fn::default())
                } else {
                    quote!(#view_fn())
                };
                quote! {{
                    let __bytes = #raw_expr;
                    let mut __v = #ctor;
                    ::sbe_domain_mapper::DataView::wrap(&mut __v, __bytes, 0, __bytes.len());
                    __v
                }}
            } else if *as_string {
                let trimmed = quote! {{
                    let __raw = #raw_expr;
                    let __end = __raw.iter().position(|&b| b == 0).unwrap_or(__raw.len());
                    ::core::str::from_utf8(&__raw[..__end])
                        .map_err(|_| ::sbe_domain_mapper::SbeError::InvalidUtf8)?
                }};
                if *as_owned_string {
                    quote! { #trimmed.to_string() }
                } else if let Some(conv) = converter_fn {
                    let conv_path: syn::Path = syn::parse_str(conv).unwrap();
                    quote! { #conv_path(#trimmed) }
                } else {
                    trimmed
                }
            } else if *as_owned_vec {
                quote! { #raw_expr.to_vec() }
            } else if let Some(conv) = converter_fn {
                let conv_path: syn::Path = syn::parse_str(conv).unwrap();
                quote! { #conv_path(#raw_expr) }
            } else {
                raw_expr
            }
        }
        BoundLeaf::BitChoice {
            offset,
            since_version,
            encoding,
            byte_order,
            bit_index,
        } => {
            let abs_off = quote!(::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + #offset);
            let read_prim = emit_read_prim_expr(*encoding, *byte_order, quote!(msg_slice), abs_off.clone());
            let end_off = encoding.byte_len();
            let check = if prevent_overruns {
                quote! {
                    if #abs_off + #end_off > msg_slice.len() {
                        return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                    }
                }
            } else {
                quote!()
            };
            quote! {{
                if header.version < #since_version || (#abs_off + #end_off) > (::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + header.block_length as usize) {
                    false
                } else {
                    #check
                    (((#read_prim) as u64) & (1u64 << #bit_index)) != 0
                }
            }}
        }
        BoundLeaf::EnumField {
            offset,
            since_version,
            enum_def,
            enum_spec,
            byte_order,
            ..
        } => {
            let abs_off = quote!(::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + #offset);
            let read_prim = emit_read_prim_expr(enum_def.encoding, *byte_order, quote!(msg_slice), abs_off.clone());
            let snake = to_snake_case(&enum_spec.enum_name);
            let null_fn = format_ident!("map_{}_null_val", snake);
            let unk_fn = format_ident!("map_{}_unknown", snake);
            let ety_path: syn::Path = syn::parse_str(&enum_spec.enum_name).unwrap();
            let prim_ty: Type = syn::parse_str(enum_def.encoding.rust_ident()).unwrap();
            let null_arm = enum_def.null_value.map(|nv| {
                let lit = int_lit(nv, enum_def.encoding);
                quote! { #lit => self.#null_fn(), }
            });
            let case_arms = enum_spec.variants.iter().filter_map(|(var_name, explicit, has_fields)| {
                if *has_fields || (explicit.is_none() && var_name.eq_ignore_ascii_case("NullVal")) {
                    return None;
                }
                let target_case = explicit.as_deref().unwrap_or(var_name.as_str());
                let cdef = enum_def
                    .cases
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(target_case))?;
                let lit = int_lit(cdef.value, enum_def.encoding);
                let v_ident = format_ident!("{}", var_name);
                Some(quote! { #lit => #ety_path::#v_ident, })
            });
            let end_off = enum_def.encoding.byte_len();
            quote! {{
                if header.version < #since_version || (#abs_off + #end_off) > (::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + header.block_length as usize) {
                    self.#null_fn()
                } else {
                    let __raw: #prim_ty = #read_prim;
                    match __raw {
                        #null_arm
                        #(#case_arms)*
                        __other => self.#unk_fn(__other),
                    }
                }
            }}
        }
        BoundLeaf::VarData {
            data_index,
            field,
            as_owned_string,
            as_bytes,
            as_owned_vec,
            view_factory,
            converter_fn,
            ..
        } => {
            let slice_var = format_ident!("__var_data_{data_index}_slice");
            let str_expr = if field.is_text() {
                quote! {
                    ::core::str::from_utf8(#slice_var)
                        .map_err(|_| ::sbe_domain_mapper::SbeError::InvalidUtf8)?
                }
            } else {
                quote! { #slice_var }
            };
            if let Some(vf) = view_factory {
                let view_fn: syn::Path = syn::parse_str(&vf.fn_path).unwrap();
                let ctor = if vf.is_struct_default {
                    quote!(#view_fn::default())
                } else {
                    quote!(#view_fn())
                };
                quote! {{
                    let mut __v = #ctor;
                    ::sbe_domain_mapper::DataView::wrap(&mut __v, #slice_var, 0, #slice_var.len());
                    __v
                }}
            } else if *as_owned_vec {
                quote! { #slice_var.to_vec() }
            } else if *as_bytes {
                if let Some(conv) = converter_fn {
                    let conv_path: syn::Path = syn::parse_str(conv).unwrap();
                    quote! { #conv_path(#slice_var) }
                } else {
                    quote! { #slice_var }
                }
            } else if *as_owned_string {
                quote! { (#str_expr).to_string() }
            } else if let Some(conv) = converter_fn {
                let conv_path: syn::Path = syn::parse_str(conv).unwrap();
                quote! { #conv_path(#str_expr) }
            } else {
                str_expr
            }
        }
        BoundLeaf::CompositeFactory { factory, bindings, .. }
        | BoundLeaf::SelfMessageFactory { factory, bindings } => {
            let mut sub_args = Vec::new();
            let mut field_inits = Vec::new();
            for sub_bp in bindings.iter() {
                let id = *next_tmp;
                *next_tmp += 1;
                let sub_var = format_ident!("__sub_{id}_{}", to_snake_case(&sub_bp.param_name));
                let expr = emit_decode_binding(
                    msg_snake,
                    sub_bp,
                    check_ranges,
                    prevent_overruns,
                    next_tmp,
                    grp_vars,
                    stmts,
                );
                stmts.push(quote! { let #sub_var = #expr; });
                sub_args.push(quote!(#sub_var));
                let fname = format_ident!("{}", sub_bp.param_name);
                field_inits.push(quote!(#fname: #sub_var));
            }
            match &factory.kind {
                DomainFactoryKind::StructFields => {
                    let spath: syn::Path = syn::parse_str(&factory.output_ty_str).unwrap();
                    quote! { #spath { #(#field_inits),* } }
                }
                DomainFactoryKind::FreeFunction(fpath) => {
                    let f: syn::Path = syn::parse_str(fpath).unwrap();
                    quote! { #f(#(#sub_args),*) }
                }
                DomainFactoryKind::AssociatedFunction { type_path, fn_name } => {
                    let tpath: syn::Path = syn::parse_str(type_path).unwrap();
                    let fident = format_ident!("{}", fn_name);
                    quote! { #tpath::#fident(#(#sub_args),*) }
                }
            }
        }
        BoundLeaf::RepeatingGroup { group_name, .. } => {
            if let Some(grp_var) = grp_vars.get(group_name) {
                quote! { #grp_var }
            } else {
                let fn_ident = format_ident!("map_{}_{}", msg_snake, to_snake_case(group_name));
                quote! { self.#fn_ident(msg_slice, &mut cursor) }
            }
        }
        BoundLeaf::Unmapped { param_name, .. } => {
            let fn_ident = format_ident!("supply_{}_{}", msg_snake, to_snake_case(param_name));
            quote! { self.#fn_ident(msg_slice, ::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH) }
        }
    }
}

fn emit_decode_primitive(
    since_version: u16,
    def: &PrimitiveTypeDef,
    byte_order: ByteOrder,
    abs_off: TokenStream,
    check_ranges: bool,
    prevent_overruns: bool,
) -> TokenStream {
    let prim_ty: Type = syn::parse_str(def.primitive.rust_ident()).unwrap();
    if def.presence == Presence::Constant {
        let val_lit = emit_const_prim(def);
        return quote! { #val_lit };
    }
    let size = def.primitive.byte_len();
    let read_expr = emit_read_prim_expr(def.primitive, byte_order, quote!(msg_slice), abs_off.clone());
    let bound_check = if prevent_overruns {
        quote! {
            if (#abs_off).checked_add(#size).is_none_or(|__end| __end > msg_slice.len()) {
                return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
            }
        }
    } else {
        quote!()
    };
    let range_check = if check_ranges && def.primitive.is_integer() {
        let null_check = if def.presence == Presence::Optional {
            def.effective_null().map(|nv| {
                let nlit = int_lit(nv, def.primitive);
                quote! { if __v != #nlit }
            })
        } else {
            None
        };
        let min_chk = def.effective_min().map(|mv| {
            let mlit = int_lit(mv, def.primitive);
            quote! { if __v < #mlit { return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::OutOfRange); } }
        });
        let max_chk = def.effective_max().map(|mv| {
            let mlit = int_lit(mv, def.primitive);
            quote! { if __v > #mlit { return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::OutOfRange); } }
        });
        match null_check {
            Some(nc) => quote! { #nc { #min_chk #max_chk } },
            None => quote! { #min_chk #max_chk },
        }
    } else {
        quote!()
    };
    let absent_val: TokenStream = if let Some(nv) = def.effective_null() {
        let lit = int_lit(nv, def.primitive);
        quote!(#lit)
    } else if matches!(def.primitive, PrimitiveKind::Float | PrimitiveKind::Double) {
        quote!(0.0)
    } else {
        quote!(0)
    };
    quote! {{
        if header.version < #since_version || (#abs_off).checked_add(#size).is_none_or(|__end| __end > (::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + header.block_length as usize)) {
            #absent_val
        } else {
            #bound_check
            let __v: #prim_ty = #read_expr;
            #range_check
            __v
        }
    }}
}

fn emit_decode_fixed_bytes(
    since_version: u16,
    total_len: usize,
    abs_off: TokenStream,
    prevent_overruns: bool,
    _byte_order: ByteOrder,
) -> TokenStream {
    let check = if prevent_overruns {
        quote! {
            if (#abs_off).checked_add(#total_len).is_none_or(|__end| __end > msg_slice.len()) {
                return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
            }
        }
    } else {
        quote!()
    };
    quote! {{
        if header.version < #since_version || (#abs_off).checked_add(#total_len).is_none_or(|__end| __end > (::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH + header.block_length as usize)) {
            &[] as &[u8]
        } else {
            #check
            &msg_slice[#abs_off..#abs_off + #total_len]
        }
    }}
}

pub fn emit_proxy_trait(
    plan: &ProxyPlan,
    discovered: &DiscoveredElements,
) -> TokenStream {
    let trait_ident = format_ident!("{}", plan.config.trait_name);
    let check_ranges = plan.config.check_field_values_are_in_range;
    let mut required_methods = Vec::new();
    let mut default_methods = Vec::new();
    let mut emitted_aux = BTreeSet::new();

    match plan.config.offer_strategy {
        OfferStrategy::Offer => {
            required_methods.push(quote! {
                fn offer(&mut self, buffer: &[u8], offset: usize, length: usize) -> i64;
            });
        }
        OfferStrategy::TryClaim => {
            required_methods.push(quote! {
                fn try_claim(&mut self, length: usize) -> i64;
                fn is_try_claim_successful(&self, claim_result: i64) -> bool;
                fn claimed_buffer(&mut self) -> &mut [u8];
                fn claimed_offset(&mut self) -> usize;
                fn commit(&mut self);
            });
        }
    }

    for mapped in &plan.messages {
        let msg = &mapped.schema;
        let msg_snake = to_snake_case(&mapped.method.method_name);
        let method_ident = format_ident!("{}", mapped.method.method_name);

        collect_proxy_required_methods(
            &msg_snake,
            &mapped.bindings,
            &mut emitted_aux,
            &mut required_methods,
        );

        let fn_params: Vec<TokenStream> = mapped
            .method
            .params
            .iter()
            .map(|p| {
                let ident = format_ident!("{}", p.name);
                let ty = &p.ty;
                quote! { #ident: #ty }
            })
            .collect();

        // Compute total length expression: 8 (header) + block_length + sum of var_data lengths
        let mut var_len_exprs = Vec::new();
        let mut prepare_stmts = Vec::new();
        let mut encode_stmts = Vec::new();

        let header_len = 8usize;
        let block_len = msg.block_length as u16;
        let template_id = msg.id;
        let schema_id = msg.schema_id;
        let version = msg.version;

        let mut next_tmp = 0usize;
        for bp in &mapped.bindings {
            emit_proxy_param_prepare(
                &msg_snake,
                bp,
                quote!(),
                discovered,
                check_ranges,
                &mut next_tmp,
                &mut prepare_stmts,
                &mut encode_stmts,
            );
        }

        // Write groups (during encode_stmts) then var_data fields in schema order after fixed block!
        let has_var_cursor =
            !msg.data_fields.is_empty() || has_repeating_group_binding(&mapped.bindings);
        let var_cursor_init = if has_var_cursor {
            quote! {
                let mut __var_cursor: usize = #header_len + (#block_len as usize);
            }
        } else {
            quote!()
        };
        let mut var_write_stmts = Vec::new();
        for (idx, df) in msg.data_fields.iter().enumerate() {
            let slice_ident = format_ident!("__proxy_vd_{idx}");
            let len_sz = df.length_type.byte_len();
            let max_vd_len = var_data_len_max(df.length_type);
            let len_expr = quote!((#slice_ident.len()));
            let write_len = emit_write_prim_expr(
                df.length_type,
                msg.byte_order,
                quote!(__dst),
                quote!(__var_cursor),
                len_expr,
            );
            var_len_exprs.push(quote!(#len_sz + #slice_ident.len()));
            var_write_stmts.push(quote! {
                assert!(#slice_ident.len() <= #max_vd_len, "SBE var-data exceeds length prefix max");
                #write_len
                __var_cursor += #len_sz;
                __dst[__var_cursor..__var_cursor + #slice_ident.len()].copy_from_slice(#slice_ident);
                __var_cursor += #slice_ident.len();
            });
        }

        // Ensure every var_data slot has a default empty slice if unmapped/omitted
        let mut default_vd_inits = Vec::new();
        for idx in 0..msg.data_fields.len() {
            let bound = has_var_data_index(&mapped.bindings, idx);
            if !bound {
                let slice_ident = format_ident!("__proxy_vd_{idx}");
                default_vd_inits.push(quote! { let #slice_ident: &[u8] = &[]; });
            }
        }

        let fixed_total = header_len + (block_len as usize);
        let total_len_expr = if var_len_exprs.is_empty() {
            quote! { #fixed_total }
        } else {
            quote! { #fixed_total #(+ #var_len_exprs)* }
        };

        let hdr_encode = match msg.byte_order {
            ByteOrder::BigEndian => quote!(__hdr.encode_be()),
            ByteOrder::LittleEndian => quote!(__hdr.encode_le()),
        };

        let encode_body_no_zero = quote! {
            let __hdr = ::sbe_domain_mapper::SbeMessageHeader {
                block_length: #block_len,
                template_id: #template_id,
                schema_id: #schema_id,
                version: #version,
            };
            let __hdr_bytes = #hdr_encode;
            __dst[0..8].copy_from_slice(&__hdr_bytes);
            #var_cursor_init
            #(#encode_stmts)*
            #(#var_write_stmts)*
        };
        let encode_body_with_zero = quote! {
            let __hdr = ::sbe_domain_mapper::SbeMessageHeader {
                block_length: #block_len,
                template_id: #template_id,
                schema_id: #schema_id,
                version: #version,
            };
            let __hdr_bytes = #hdr_encode;
            __dst[0..8].copy_from_slice(&__hdr_bytes);
            __dst[8..#fixed_total].fill(0);
            #var_cursor_init
            #(#encode_stmts)*
            #(#var_write_stmts)*
        };

        let method_body = match plan.config.offer_strategy {
            OfferStrategy::Offer => {
                let alloc_buf = if msg.data_fields.is_empty()
                    && msg.groups.is_empty()
                    && fixed_total <= 4096
                {
                    quote! {
                        let mut __buf = [0u8; #fixed_total];
                    }
                } else {
                    quote! {
                        let mut __buf = ::std::vec![0u8; __total_len];
                    }
                };
                quote! {
                    #(#default_vd_inits)*
                    #(#prepare_stmts)*
                    let __total_len = #total_len_expr;
                    #alloc_buf
                    let __dst: &mut [u8] = &mut __buf;
                    #encode_body_no_zero
                    self.offer(&__buf, 0, __total_len)
                }
            }
            OfferStrategy::TryClaim => quote! {
                #(#default_vd_inits)*
                #(#prepare_stmts)*
                let __total_len = #total_len_expr;
                let __claim_res = self.try_claim(__total_len);
                if !self.is_try_claim_successful(__claim_res) {
                    return __claim_res;
                }
                let __off = self.claimed_offset();
                {
                    let __dst: &mut [u8] = &mut self.claimed_buffer()[__off..__off + __total_len];
                    #encode_body_with_zero
                }
                self.commit();
                __claim_res
            },
        };

        default_methods.push(quote! {
            #[allow(clippy::too_many_arguments)]
            fn #method_ident(&mut self, #(#fn_params),*) -> i64 {
                #method_body
            }
        });
    }

    quote! {
        pub trait #trait_ident {
            #(#required_methods)*
            #(#default_methods)*
        }
    }
}

fn collect_proxy_required_methods(
    msg_snake: &str,
    bindings: &[BoundParam],
    emitted_aux: &mut BTreeSet<String>,
    required_methods: &mut Vec<TokenStream>,
) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::RepeatingGroup {
                group_name,
                ..
            } => {
                let fn_name = format!("encode_{}_{}", msg_snake, to_snake_case(group_name));
                if emitted_aux.insert(fn_name.clone()) {
                    let fn_ident = format_ident!("{fn_name}");
                    let pty = &bp.param_ty;
                    required_methods.push(quote! {
                        fn #fn_ident(&mut self, dst: &mut [u8], cursor: &mut usize, param: #pty);
                    });
                }
            }
            BoundLeaf::Unmapped {
                param_name,
                target_ty,
            } => {
                let fn_name = format!("encode_unmapped_{}_{}", msg_snake, to_snake_case(param_name));
                if emitted_aux.insert(fn_name.clone()) {
                    let fn_ident = format_ident!("{fn_name}");
                    required_methods.push(quote! {
                        fn #fn_ident(&mut self, dst: &mut [u8], block_offset: usize, param: #target_ty);
                    });
                }
            }
            BoundLeaf::CompositeFactory { bindings: sub, .. }
            | BoundLeaf::SelfMessageFactory { bindings: sub, .. } => {
                collect_proxy_required_methods(msg_snake, sub, emitted_aux, required_methods);
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_proxy_param_prepare(
    msg_snake: &str,
    bp: &BoundParam,
    parent_access: TokenStream,
    discovered: &DiscoveredElements,
    check_ranges: bool,
    next_tmp: &mut usize,
    prepare_stmts: &mut Vec<TokenStream>,
    encode_stmts: &mut Vec<TokenStream>,
) {
    let val_expr = if parent_access.is_empty() {
        let p_ident = format_ident!("{}", bp.param_name);
        quote!(#p_ident)
    } else {
        parent_access
    };

    match &bp.binding {
        BoundLeaf::PrimitiveBlock {
            offset,
            def,
            byte_order,
            converter_fn,
            ..
        } => {
            if def.presence == Presence::Constant {
                return;
            }
            let raw_expr = if let Some(conv) = converter_fn {
                let cp: syn::Path = syn::parse_str(conv).unwrap();
                quote!(#cp(#val_expr))
            } else {
                val_expr
            };
            let range_check = if check_ranges && def.primitive.is_integer() {
                let min_chk = def.effective_min().map(|mv| {
                    let mlit = int_lit(mv, def.primitive);
                    quote! { debug_assert!(__v >= #mlit, "SBE field out of min range"); }
                });
                let max_chk = def.effective_max().map(|mv| {
                    let mlit = int_lit(mv, def.primitive);
                    quote! { debug_assert!(__v <= #mlit, "SBE field out of max range"); }
                });
                quote!(#min_chk #max_chk)
            } else {
                quote!()
            };
            let abs_off = quote!(8usize + #offset);
            let write_stmt = emit_write_prim_expr(
                def.primitive,
                *byte_order,
                quote!(__dst),
                abs_off,
                quote!(__v),
            );
            let prim_ty: Type = syn::parse_str(def.primitive.rust_ident()).unwrap();
            encode_stmts.push(quote! {
                {
                    let __v: #prim_ty = #raw_expr;
                    #range_check
                    #write_stmt
                }
            });
        }
        BoundLeaf::FixedArray {
            offset,
            def,
            view_factory,
            converter_fn,
            as_string,
            ..
        } => {
            let abs_off = quote!(8usize + #offset);
            let max_len = def.byte_len();
            let slice_expr = if view_factory.is_some() {
                quote!(::sbe_domain_mapper::DataView::as_slice(&#val_expr))
            } else if let Some(conv) = converter_fn {
                let cp: syn::Path = syn::parse_str(conv).unwrap();
                if *as_string {
                    quote!(#cp(#val_expr).as_bytes())
                } else {
                    quote!(#cp(#val_expr))
                }
            } else if *as_string {
                quote!(#val_expr.as_bytes())
            } else {
                quote!(&#val_expr[..])
            };
            encode_stmts.push(quote! {
                {
                    let __b: &[u8] = #slice_expr;
                    let __n = __b.len().min(#max_len);
                    __dst[#abs_off..#abs_off + __n].copy_from_slice(&__b[..__n]);
                }
            });
        }
        BoundLeaf::BitChoice {
            offset,
            encoding,
            byte_order,
            bit_index,
            ..
        } => {
            let abs_off = quote!(8usize + #offset);
            let read_cur = emit_read_prim_expr(*encoding, *byte_order, quote!(__dst), abs_off.clone());
            let write_cur = emit_write_prim_expr(
                *encoding,
                *byte_order,
                quote!(__dst),
                abs_off,
                quote!(__updated),
            );
            encode_stmts.push(quote! {
                if #val_expr {
                    let __cur = (#read_cur) as u64;
                    let __updated = __cur | (1u64 << #bit_index);
                    #write_cur
                }
            });
        }
        BoundLeaf::EnumField {
            offset,
            enum_def,
            enum_spec,
            byte_order,
            ..
        } => {
            let abs_off = quote!(8usize + #offset);
            let ety: syn::Path = syn::parse_str(&enum_spec.enum_name).unwrap();
            let prim_ty: Type = syn::parse_str(enum_def.encoding.rust_ident()).unwrap();
            let arms = enum_spec.variants.iter().map(|(vname, explicit, has_fields)| {
                let v_ident = format_ident!("{}", vname);
                if *has_fields {
                    return quote! { #ety::#v_ident(__raw) => __raw, };
                }
                if explicit.is_none() && vname.eq_ignore_ascii_case("NullVal") {
                    let nv = enum_def.null_value.unwrap_or(0);
                    let lit = int_lit(nv, enum_def.encoding);
                    return quote! { #ety::#v_ident => #lit, };
                }
                let target_case = explicit.as_deref().unwrap_or(vname.as_str());
                let cdef = enum_def
                    .cases
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(target_case))
                    .unwrap();
                let lit = int_lit(cdef.value, enum_def.encoding);
                quote! { #ety::#v_ident => #lit, }
            });
            let write_stmt = emit_write_prim_expr(
                enum_def.encoding,
                *byte_order,
                quote!(__dst),
                abs_off,
                quote!(__ev),
            );
            encode_stmts.push(quote! {
                let __ev: #prim_ty = match #val_expr {
                    #(#arms)*
                };
                #write_stmt
            });
        }
        BoundLeaf::VarData {
            data_index,
            field,
            view_factory,
            converter_fn,
            ..
        } => {
            let slice_ident = format_ident!("__proxy_vd_{data_index}");
            let expr = if view_factory.is_some() {
                quote!(::sbe_domain_mapper::DataView::as_slice(&#val_expr))
            } else if let Some(conv) = converter_fn {
                let cp: syn::Path = syn::parse_str(conv).unwrap();
                if field.is_text() {
                    quote!(#cp(#val_expr).as_bytes())
                } else {
                    quote!(#cp(#val_expr))
                }
            } else if field.is_text() {
                quote!(#val_expr.as_bytes())
            } else {
                quote!(&#val_expr[..])
            };
            prepare_stmts.push(quote! { let #slice_ident: &[u8] = #expr; });
        }
        BoundLeaf::CompositeFactory {
            factory, bindings, ..
        }
        | BoundLeaf::SelfMessageFactory { factory, bindings } => {
            let root_id = *next_tmp;
            *next_tmp += 1;
            let root_var = format_ident!("__proxy_root_{root_id}_{}", to_snake_case(&bp.param_name));
            prepare_stmts.push(quote! { let ref #root_var = #val_expr; });
            let domain_name = strip_ref_prefix(&factory.output_ty_str);
            let accessors = discovered
                .domain_accessors
                .get(domain_name)
                .map(|v| v.as_slice())
                .unwrap_or(&[]);

            for sub_bp in bindings {
                let sub_target_norm = normalize_ident(sub_bp.param_name.as_str());
                let mut access_expr = None;
                // Prefer matching accessor method (supporting #[sbe_path] or get* / get_* prefix stripping)
                for acc in accessors {
                    let stripped = strip_get_prefix(&acc.method_name);
                    if normalize_ident(&acc.method_name) == sub_target_norm
                        || normalize_ident(stripped) == sub_target_norm
                    {
                        let m = format_ident!("{}", acc.method_name);
                        access_expr = Some(quote!(#root_var.#m()));
                        break;
                    }
                }
                let final_access = access_expr.unwrap_or_else(|| {
                    let f = format_ident!("{}", sub_bp.param_name);
                    let need_as_deref = matches!(sub_bp.binding, BoundLeaf::VarData { .. } | BoundLeaf::FixedArray { .. });
                    if need_as_deref && !sub_bp.param_ty_str.starts_with('&') {
                        quote!(&#root_var.#f)
                    } else {
                        quote!(#root_var.#f)
                    }
                });
                emit_proxy_param_prepare(
                    msg_snake,
                    sub_bp,
                    final_access,
                    discovered,
                    check_ranges,
                    next_tmp,
                    prepare_stmts,
                    encode_stmts,
                );
            }
        }
        BoundLeaf::RepeatingGroup { group_name, .. } => {
            let fn_ident = format_ident!("encode_{}_{}", msg_snake, to_snake_case(group_name));
            encode_stmts.push(quote! {
                self.#fn_ident(__dst, &mut __var_cursor, #val_expr);
            });
        }
        BoundLeaf::Unmapped { param_name, .. } => {
            let fn_ident = format_ident!("encode_unmapped_{}_{}", msg_snake, to_snake_case(param_name));
            encode_stmts.push(quote! {
                self.#fn_ident(__dst, 8usize, #val_expr);
            });
        }
    }
}

fn has_var_data_index(bindings: &[BoundParam], target: usize) -> bool {
    bindings.iter().any(|b| match &b.binding {
        BoundLeaf::VarData { data_index, .. } => *data_index == target,
        BoundLeaf::CompositeFactory { bindings, .. }
        | BoundLeaf::SelfMessageFactory { bindings, .. } => has_var_data_index(bindings, target),
        _ => false,
    })
}

fn emit_read_prim_expr(
    kind: PrimitiveKind,
    order: ByteOrder,
    buf: TokenStream,
    off: TokenStream,
) -> TokenStream {
    let helper = match (kind, order) {
        (PrimitiveKind::Char | PrimitiveKind::Uint8, _) => format_ident!("read_u8"),
        (PrimitiveKind::Int8, _) => format_ident!("read_i8"),
        (PrimitiveKind::Int16, ByteOrder::LittleEndian) => format_ident!("read_i16_le"),
        (PrimitiveKind::Int16, ByteOrder::BigEndian) => format_ident!("read_i16_be"),
        (PrimitiveKind::Uint16, ByteOrder::LittleEndian) => format_ident!("read_u16_le"),
        (PrimitiveKind::Uint16, ByteOrder::BigEndian) => format_ident!("read_u16_be"),
        (PrimitiveKind::Int32, ByteOrder::LittleEndian) => format_ident!("read_i32_le"),
        (PrimitiveKind::Int32, ByteOrder::BigEndian) => format_ident!("read_i32_be"),
        (PrimitiveKind::Uint32, ByteOrder::LittleEndian) => format_ident!("read_u32_le"),
        (PrimitiveKind::Uint32, ByteOrder::BigEndian) => format_ident!("read_u32_be"),
        (PrimitiveKind::Int64, ByteOrder::LittleEndian) => format_ident!("read_i64_le"),
        (PrimitiveKind::Int64, ByteOrder::BigEndian) => format_ident!("read_i64_be"),
        (PrimitiveKind::Uint64, ByteOrder::LittleEndian) => format_ident!("read_u64_le"),
        (PrimitiveKind::Uint64, ByteOrder::BigEndian) => format_ident!("read_u64_be"),
        (PrimitiveKind::Float, ByteOrder::LittleEndian) => format_ident!("read_f32_le"),
        (PrimitiveKind::Float, ByteOrder::BigEndian) => format_ident!("read_f32_be"),
        (PrimitiveKind::Double, ByteOrder::LittleEndian) => format_ident!("read_f64_le"),
        (PrimitiveKind::Double, ByteOrder::BigEndian) => format_ident!("read_f64_be"),
    };
    quote! { ::sbe_domain_mapper::wire::#helper(#buf, #off) }
}

fn emit_write_prim_expr(
    kind: PrimitiveKind,
    order: ByteOrder,
    buf: TokenStream,
    off: TokenStream,
    val: TokenStream,
) -> TokenStream {
    let helper = match (kind, order) {
        (PrimitiveKind::Char | PrimitiveKind::Uint8, _) => format_ident!("write_u8"),
        (PrimitiveKind::Int8, _) => format_ident!("write_i8"),
        (PrimitiveKind::Int16, ByteOrder::LittleEndian) => format_ident!("write_i16_le"),
        (PrimitiveKind::Int16, ByteOrder::BigEndian) => format_ident!("write_i16_be"),
        (PrimitiveKind::Uint16, ByteOrder::LittleEndian) => format_ident!("write_u16_le"),
        (PrimitiveKind::Uint16, ByteOrder::BigEndian) => format_ident!("write_u16_be"),
        (PrimitiveKind::Int32, ByteOrder::LittleEndian) => format_ident!("write_i32_le"),
        (PrimitiveKind::Int32, ByteOrder::BigEndian) => format_ident!("write_i32_be"),
        (PrimitiveKind::Uint32, ByteOrder::LittleEndian) => format_ident!("write_u32_le"),
        (PrimitiveKind::Uint32, ByteOrder::BigEndian) => format_ident!("write_u32_be"),
        (PrimitiveKind::Int64, ByteOrder::LittleEndian) => format_ident!("write_i64_le"),
        (PrimitiveKind::Int64, ByteOrder::BigEndian) => format_ident!("write_i64_be"),
        (PrimitiveKind::Uint64, ByteOrder::LittleEndian) => format_ident!("write_u64_le"),
        (PrimitiveKind::Uint64, ByteOrder::BigEndian) => format_ident!("write_u64_be"),
        (PrimitiveKind::Float, ByteOrder::LittleEndian) => format_ident!("write_f32_le"),
        (PrimitiveKind::Float, ByteOrder::BigEndian) => format_ident!("write_f32_be"),
        (PrimitiveKind::Double, ByteOrder::LittleEndian) => format_ident!("write_f64_le"),
        (PrimitiveKind::Double, ByteOrder::BigEndian) => format_ident!("write_f64_be"),
    };
    quote! { ::sbe_domain_mapper::wire::#helper(#buf, #off, (#val) as _); }
}

fn int_lit(val: i128, kind: PrimitiveKind) -> proc_macro2::Literal {
    match kind {
        PrimitiveKind::Char | PrimitiveKind::Uint8 => proc_macro2::Literal::u8_suffixed(val as u8),
        PrimitiveKind::Int8 => proc_macro2::Literal::i8_suffixed(val as i8),
        PrimitiveKind::Int16 => proc_macro2::Literal::i16_suffixed(val as i16),
        PrimitiveKind::Uint16 => proc_macro2::Literal::u16_suffixed(val as u16),
        PrimitiveKind::Int32 => proc_macro2::Literal::i32_suffixed(val as i32),
        PrimitiveKind::Uint32 => proc_macro2::Literal::u32_suffixed(val as u32),
        PrimitiveKind::Int64 => proc_macro2::Literal::i64_suffixed(val as i64),
        PrimitiveKind::Uint64 => proc_macro2::Literal::u64_suffixed(val as u64),
        PrimitiveKind::Float => proc_macro2::Literal::f32_suffixed(val as f32),
        PrimitiveKind::Double => proc_macro2::Literal::f64_suffixed(val as f64),
    }
}

fn emit_const_prim(def: &PrimitiveTypeDef) -> TokenStream {
    let raw = def.const_value.as_deref().unwrap_or("0");
    if let Ok(v) = raw.parse::<i128>() {
        let lit = int_lit(v, def.primitive);
        quote!(#lit)
    } else if def.primitive == PrimitiveKind::Char && raw.len() == 1 {
        let lit = proc_macro2::Literal::u8_suffixed(raw.as_bytes()[0]);
        quote!(#lit)
    } else {
        let lit = proc_macro2::Literal::i32_suffixed(0);
        quote!(#lit)
    }
}

pub fn emit_var_len_note(_data_fields: &[DataField], _emitted: &BTreeSet<String>) {}
