use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::Type;

use crate::discovery::{DiscoveredElements, DomainFactoryKind};
use crate::mapper::{
    normalize_ident, strip_get_prefix, strip_raw_prefix, strip_ref_prefix, to_snake_case,
    AdapterPlan, BoundLeaf, BoundParam, OfferStrategy, ProxyPlan,
};
use crate::schema::{
    fits_primitive, ByteOrder, DataField, GroupField, Presence, PrimitiveKind, PrimitiveTypeDef,
};

fn make_ident(raw: &str) -> syn::Ident {
    let clean = strip_raw_prefix(raw);
    syn::parse_str::<syn::Ident>(raw).unwrap_or_else(|_| format_ident!("r#{}", clean))
}

fn collect_bound_group_names(bindings: &[BoundParam], out: &mut BTreeSet<String>) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::RepeatingGroup { group_name, .. } => {
                out.insert(group_name.clone());
            }
            BoundLeaf::CompositeFactory { bindings, .. }
            | BoundLeaf::SelfMessageFactory { bindings, .. } => {
                collect_bound_group_names(bindings, out);
            }
            _ => {}
        }
    }
}

fn emit_read_usize_expr(
    kind: PrimitiveKind,
    order: ByteOrder,
    buf: TokenStream,
    off: TokenStream,
    prevent_overruns: bool,
) -> TokenStream {
    let read = emit_read_prim_expr(kind, order, buf, off);
    if prevent_overruns {
        quote! {
            usize::try_from(#read).map_err(|_| ::sbe_domain_mapper::SbeError::BufferOverrun)?
        }
    } else {
        quote! { (#read) as usize }
    }
}

fn emit_skip_group(
    g: &GroupField,
    byte_order: ByteOrder,
    prevent_overruns: bool,
    next_tmp: &mut usize,
) -> TokenStream {
    let id = *next_tmp;
    *next_tmp += 1;
    let dim_len = g.dim_byte_len;
    let blk_off = g.block_len_offset;
    let num_off = g.num_in_group_offset;
    let read_blk = emit_read_usize_expr(
        g.block_len_kind,
        byte_order,
        quote!(msg_slice),
        quote!(cursor + #blk_off),
        prevent_overruns,
    );
    let read_num = emit_read_usize_expr(
        g.num_in_group_kind,
        byte_order,
        quote!(msg_slice),
        quote!(cursor + #num_off),
        prevent_overruns,
    );
    let blk_var = format_ident!("__skip_blk_len_{id}");
    let num_var = format_ident!("__skip_num_{id}");
    let check_dim = if prevent_overruns {
        quote! {
            if cursor.checked_add(#dim_len).is_none_or(|__end| __end > msg_slice.len()) {
                return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
            }
        }
    } else {
        quote!()
    };
    let check_entry = if prevent_overruns {
        quote! {
            if cursor.checked_add(#blk_var).is_none_or(|__end| __end > msg_slice.len()) {
                return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
            }
        }
    } else {
        quote!()
    };
    let nested_groups: Vec<TokenStream> = g
        .groups
        .iter()
        .map(|ng| emit_skip_group(ng, byte_order, prevent_overruns, next_tmp))
        .collect();
    let nested_data: Vec<TokenStream> = g
        .data_fields
        .iter()
        .enumerate()
        .map(|(nidx, ndf)| {
            let len_size = ndf.length_type.byte_len();
            let read_len = emit_read_usize_expr(
                ndf.length_type,
                byte_order,
                quote!(msg_slice),
                quote!(cursor),
                prevent_overruns,
            );
            let len_var = format_ident!("__skip_vd_len_{id}_{nidx}");
            let c1 = if prevent_overruns {
                quote! {
                    if cursor.checked_add(#len_size).is_none_or(|__end| __end > msg_slice.len()) {
                        return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                    }
                }
            } else {
                quote!()
            };
            let c2 = if prevent_overruns {
                quote! {
                    if cursor.checked_add(#len_var).is_none_or(|__end| __end > msg_slice.len()) {
                        return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                    }
                }
            } else {
                quote!()
            };
            let body = quote! {
                #c1
                let #len_var: usize = #read_len;
                cursor += #len_size;
                #c2
                cursor += #len_var;
            };
            if ndf.since_version > 0 {
                let sv = ndf.since_version;
                quote! { if header.version >= #sv { #body } }
            } else {
                body
            }
        })
        .collect();
    let skip_body = if g.groups.is_empty() && g.data_fields.is_empty() {
        let total_var = format_ident!("__skip_total_{id}");
        let advance = if prevent_overruns {
            quote! {
                let Some(#total_var) = #num_var.checked_mul(#blk_var) else {
                    return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                };
                if cursor.checked_add(#total_var).is_none_or(|__end| __end > msg_slice.len()) {
                    return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                }
                cursor += #total_var;
            }
        } else {
            quote! {
                cursor += #num_var * #blk_var;
            }
        };
        quote! {
            #check_dim
            let #blk_var: usize = #read_blk;
            let #num_var: usize = #read_num;
            cursor += #dim_len;
            #advance
        }
    } else {
        let iter_start = format_ident!("__skip_iter_start_{id}");
        quote! {
            #check_dim
            let #blk_var: usize = #read_blk;
            let #num_var: usize = #read_num;
            cursor += #dim_len;
            for _ in 0..#num_var {
                let #iter_start = cursor;
                #check_entry
                cursor += #blk_var;
                #(#nested_groups)*
                #(#nested_data)*
                if cursor == #iter_start {
                    break;
                }
            }
        }
    };
    if g.since_version > 0 {
        let sv = g.since_version;
        quote! { if header.version >= #sv { #skip_body } }
    } else {
        skip_body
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
    let trait_ident = make_ident(&plan.config.trait_name);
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
        let handler_method = make_ident(&mapped.method.method_name);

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

        // Decode bound repeating groups and skip unbound groups in SBE schema XML wire order.
        let mut bound_group_names = BTreeSet::new();
        collect_bound_group_names(&mapped.bindings, &mut bound_group_names);
        let needed = if !mapped.schema.data_fields.is_empty() {
            mapped.schema.groups.len()
        } else {
            mapped
                .schema
                .groups
                .iter()
                .rposition(|g| bound_group_names.contains(&g.name))
                .map_or(0, |idx| idx + 1)
        };
        for (gidx, g) in mapped.schema.groups[..needed].iter().enumerate() {
            if bound_group_names.contains(&g.name) {
                let fn_ident = format_ident!("map_{}_{}", msg_snake, to_snake_case(&g.name));
                let var_ident = format_ident!("__grp_{gidx}_{}", to_snake_case(&g.name));
                decode_stmts.push(quote! {
                    let #var_ident = self.#fn_ident(msg_slice, &mut cursor);
                });
                grp_vars.insert(g.name.clone(), var_ident);
            } else {
                decode_stmts.push(emit_skip_group(
                    g,
                    byte_order,
                    prevent_overruns,
                    &mut next_tmp,
                ));
            }
        }

        let mut var_data_stmts = Vec::new();
        for (idx, df) in mapped.schema.data_fields.iter().enumerate() {
            let len_var = format_ident!("__var_data_{idx}_len");
            let slice_var = format_ident!("__var_data_{idx}_slice");
            let read_len_expr = emit_read_usize_expr(
                df.length_type,
                byte_order,
                quote!(msg_slice),
                quote!(cursor),
                prevent_overruns,
            );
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
                let #len_var: usize = #read_len_expr;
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
                    .find(|c| normalize_ident(&c.name) == normalize_ident(target_case))?;
                let lit = int_lit(cdef.value, enum_def.encoding);
                let v_ident = make_ident(var_name);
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
                let fname = make_ident(&sub_bp.param_name);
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
                    let fident = make_ident(fn_name);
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
    let range_check = if check_ranges {
        emit_int_range_guard(def, false)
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
    let trait_ident = make_ident(&plan.config.trait_name);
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
        let method_ident = make_ident(&mapped.method.method_name);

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
                let ident = make_ident(&p.name);
                let ty = &p.ty;
                quote! { #ident: #ty }
            })
            .collect();

        // Compute total length expression: 8 (header) + block_length + groups + var_data
        let mut var_len_exprs = Vec::new();
        let mut prepare_stmts = Vec::new();
        let mut encode_stmts = Vec::new();
        let mut bound_groups: BTreeMap<String, (syn::Ident, syn::Ident)> = BTreeMap::new();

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
                &mut bound_groups,
            );
        }

        // Write groups then var_data fields in XML wire order after fixed block!
        let has_var_cursor = !msg.data_fields.is_empty() || !msg.groups.is_empty();
        let var_cursor_init = if has_var_cursor {
            quote! {
                let mut __var_cursor: usize = #header_len + (#block_len as usize);
            }
        } else {
            quote!()
        };
        let mut group_write_stmts = Vec::new();
        for g in &msg.groups {
            if let Some((val_ident, len_ident)) = bound_groups.get(&g.name) {
                let fn_ident = format_ident!("encode_{}_{}", msg_snake, to_snake_case(&g.name));
                var_len_exprs.push(quote!(#len_ident));
                group_write_stmts.push(quote! {
                    let __grp_start: usize = __var_cursor;
                    self.#fn_ident(__dst, &mut __var_cursor, #val_ident);
                    assert_eq!(
                        __var_cursor.checked_sub(__grp_start),
                        ::core::option::Option::Some(#len_ident),
                        "SBE group encoded length mismatch"
                    );
                });
            } else {
                let dim_len = g.dim_byte_len;
                let blk_off = g.block_len_offset;
                let grp_blk_len = g.block_length;
                let write_blk_len = emit_write_prim_expr(
                    g.block_len_kind,
                    msg.byte_order,
                    quote!(__dst),
                    quote!(__var_cursor + #blk_off),
                    quote!(#grp_blk_len),
                );
                var_len_exprs.push(quote!(#dim_len));
                group_write_stmts.push(quote! {
                    __dst[__var_cursor..__var_cursor + #dim_len].fill(0);
                    #write_blk_len
                    __var_cursor += #dim_len;
                });
            }
        }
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
        let total_len_expr = var_len_exprs
            .into_iter()
            .fold(quote!(#fixed_total), |acc, expr| {
                quote! { #acc.checked_add(#expr).expect("SBE encoded message length overflow") }
            });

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
            #(#group_write_stmts)*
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
            #(#group_write_stmts)*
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
                let group_snake = to_snake_case(group_name);
                let len_fn_name = format!("encoded_length_{msg_snake}_{group_snake}");
                if emitted_aux.insert(len_fn_name.clone()) {
                    let len_fn_ident = format_ident!("{len_fn_name}");
                    let pty = &bp.param_ty;
                    required_methods.push(quote! {
                        fn #len_fn_ident(&self, param: &#pty) -> usize;
                    });
                }
                let fn_name = format!("encode_{msg_snake}_{group_snake}");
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
    bound_groups: &mut BTreeMap<String, (syn::Ident, syn::Ident)>,
) {
    let val_expr = if parent_access.is_empty() {
        let p_ident = make_ident(&bp.param_name);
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
            let range_check = if check_ranges {
                emit_int_range_guard(def, true)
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
                let v_ident = make_ident(vname);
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
                    .find(|c| normalize_ident(&c.name) == normalize_ident(target_case))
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
                        let m = make_ident(&acc.method_name);
                        access_expr = Some(quote!(#root_var.#m()));
                        break;
                    }
                }
                let final_access = access_expr.unwrap_or_else(|| {
                    let f = make_ident(&sub_bp.param_name);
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
                    bound_groups,
                );
            }
        }
        BoundLeaf::RepeatingGroup { group_name, .. } => {
            if !bound_groups.contains_key(group_name) {
                let gid = *next_tmp;
                *next_tmp += 1;
                let val_ident = format_ident!("__grp_val_{gid}");
                let len_ident = format_ident!("__grp_len_{gid}");
                let len_fn_ident =
                    format_ident!("encoded_length_{}_{}", msg_snake, to_snake_case(group_name));
                prepare_stmts.push(quote! {
                    let #val_ident = #val_expr;
                    let #len_ident: usize = self.#len_fn_ident(&#val_ident);
                });
                bound_groups.insert(group_name.clone(), (val_ident, len_ident));
            }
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

fn emit_int_range_guard(def: &PrimitiveTypeDef, is_proxy: bool) -> TokenStream {
    if !def.primitive.is_integer() {
        return quote!();
    }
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
        if is_proxy {
            quote! { assert!(__v >= #mlit, "SBE field out of min range"); }
        } else {
            quote! { if __v < #mlit { return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::OutOfRange); } }
        }
    });
    let max_chk = def.effective_max().map(|mv| {
        let mlit = int_lit(mv, def.primitive);
        if is_proxy {
            quote! { assert!(__v <= #mlit, "SBE field out of max range"); }
        } else {
            quote! { if __v > #mlit { return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::OutOfRange); } }
        }
    });
    match null_check {
        Some(nc) => quote! { #nc { #min_chk #max_chk } },
        None => quote! { #min_chk #max_chk },
    }
}

fn emit_const_prim(def: &PrimitiveTypeDef) -> TokenStream {
    let raw = def.const_value.as_deref().unwrap_or("");
    match def.primitive {
        PrimitiveKind::Char => {
            if raw.len() == 1 {
                let lit = proc_macro2::Literal::u8_suffixed(raw.as_bytes()[0]);
                quote!(#lit)
            } else {
                panic!("invalid char constant '{}' for {:?}", raw, def.primitive);
            }
        }
        PrimitiveKind::Float => {
            let v = raw
                .parse::<f32>()
                .ok()
                .filter(|f| f.is_finite())
                .unwrap_or_else(|| {
                    panic!("invalid or non-finite float constant '{}' for {:?}", raw, def.primitive)
                });
            let lit = proc_macro2::Literal::f32_suffixed(v);
            quote!(#lit)
        }
        PrimitiveKind::Double => {
            let v = raw
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .unwrap_or_else(|| {
                    panic!("invalid or non-finite double constant '{}' for {:?}", raw, def.primitive)
                });
            let lit = proc_macro2::Literal::f64_suffixed(v);
            quote!(#lit)
        }
        kind => {
            let v = raw
                .parse::<i128>()
                .ok()
                .filter(|&val| fits_primitive(val, kind))
                .unwrap_or_else(|| {
                    panic!("invalid SBE constant '{}' for {:?}", raw, kind)
                });
            let lit = int_lit(v, kind);
            quote!(#lit)
        }
    }
}

pub fn emit_var_len_note(_data_fields: &[DataField], _emitted: &BTreeSet<String>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{EnumMappingSpec, HandlerOrTargetSpec, MessageMethodSpec, ParamSpec};
    use crate::mapper::{plan_adapter, plan_proxy, AdapterConfig, ProxyConfig};
    use crate::schema::{parse_schema_xml, SchemaRegistry};

    fn test_reg(xml: &str) -> SchemaRegistry {
        let mut messages = BTreeMap::new();
        parse_schema_xml(xml, &mut messages).unwrap();
        SchemaRegistry {
            messages,
            watched_files: Vec::new(),
        }
    }

    fn base_xml() -> &'static str {
        r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="10" version="3" byteOrder="littleEndian">
          <types>
            <composite name="customDim">
              <type name="numInGroup" primitiveType="uint8" offset="0"/>
              <type name="blockLength" primitiveType="uint32" offset="2"/>
            </composite>
            <composite name="varBytes">
              <type name="length" primitiveType="uint16"/>
              <type name="varData" primitiveType="uint8" length="0" characterEncoding="null"/>
            </composite>
            <type name="OptU8" primitiveType="uint8" presence="optional" minValue="10" maxValue="100"/>
            <enum name="OrdType" encodingType="uint8">
              <validValue name="ORDER_NEW">1</validValue>
            </enum>
          </types>
          <sbe:message name="Complex" id="1">
            <field name="type" id="1" type="OptU8"/>
            <field name="ordType" id="2" type="OrdType"/>
            <group name="groupA" id="3" dimensionType="customDim" sinceVersion="2">
              <field name="a" id="4" type="uint64"/>
            </group>
            <group name="groupB" id="5">
              <field name="b" id="6" type="uint64"/>
            </group>
            <group name="groupC" id="7">
              <field name="c" id="8" type="uint32"/>
              <group name="nested" id="9">
                <field name="nc" id="10" type="uint16"/>
              </group>
              <data name="nbytes" id="11" type="varBytes"/>
            </group>
            <data name="trailing" id="12" type="varBytes"/>
          </sbe:message>
          <sbe:message name="GroupOnly" id="2">
            <field name="id" id="1" type="uint32"/>
            <group name="groupA" id="2">
              <field name="a" id="3" type="uint32"/>
            </group>
            <group name="groupB" id="4">
              <field name="b" id="5" type="uint32"/>
            </group>
          </sbe:message>
        </sbe:messageSchema>"#
    }

    fn base_discovered() -> DiscoveredElements {
        let mut d = DiscoveredElements::default();
        d.enums.insert(
            "OrdType".into(),
            EnumMappingSpec {
                package: "dom".into(),
                enum_name: "OrdType".into(),
                variants: vec![("OrderNew".into(), None, false)],
            },
        );
        d
    }

    #[test]
    fn emits_raw_idents_normalized_enum_and_optional_range_asserts() {
        let reg = test_reg(base_xml());
        let mut d = base_discovered();
        let params = vec![
            ParamSpec {
                name: "r#type".into(),
                ty_str: "u8".into(),
                ty: syn::parse_str("u8").unwrap(),
                sbe_path: None,
                is_self_path: false,
            },
            ParamSpec {
                name: "ord_type".into(),
                ty_str: "OrdType".into(),
                ty: syn::parse_str("OrdType").unwrap(),
                sbe_path: None,
                is_self_path: false,
            },
        ];
        d.handlers.insert(
            "Svc".into(),
            HandlerOrTargetSpec {
                package: "dom".into(),
                type_name: "Svc".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "p.Complex".into(),
                    method_name: "r#type".into(),
                    params: params.clone(),
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );

        let a_plan = plan_adapter(
            AdapterConfig {
                trait_name: "TestAdapter".into(),
                handler_classes: vec!["Svc".into()],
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
        .unwrap();
        let a_tokens = emit_adapter_trait(&a_plan);
        syn::parse2::<syn::ItemTrait>(a_tokens.clone()).expect("adapter trait must parse");
        let a_code = a_tokens.to_string();
        assert!(a_code.contains("r#type"), "adapter should emit r#type: {a_code}");
        assert!(a_code.contains("OrdType :: OrderNew"), "normalized enum arm missing: {a_code}");

        let p_plan = plan_proxy(
            ProxyConfig {
                trait_name: "TestProxy".into(),
                target_classes: vec!["Svc".into()],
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
        let p_tokens = emit_proxy_trait(&p_plan, &d);
        syn::parse2::<syn::ItemTrait>(p_tokens.clone()).expect("proxy trait must parse");
        let p_code = p_tokens.to_string();
        assert!(p_code.contains("r#type"), "proxy should emit r#type: {p_code}");
        assert!(p_code.contains("OrdType :: OrderNew"), "proxy normalized enum arm missing: {p_code}");
        assert!(!p_code.contains("debug_assert"), "proxy must use assert! not debug_assert!: {p_code}");
        assert!(p_code.contains("if __v != 255u8"), "optional range assert must skip nullValue: {p_code}");
        assert!(p_code.contains("assert !"), "proxy must emit assert!: {p_code}");
    }

    #[test]
    fn const_prim_handles_char_digit_and_finite_int_floats() {
        let mk_const = |prim, val: &str| PrimitiveTypeDef {
            name: "C".into(),
            primitive: prim,
            length: 1,
            presence: Presence::Constant,
            const_value: Some(val.into()),
            character_encoding: None,
            min_value: None,
            max_value: None,
            null_value: None,
        };
        assert_eq!(emit_const_prim(&mk_const(PrimitiveKind::Char, "1")).to_string(), "49u8");
        assert_eq!(emit_const_prim(&mk_const(PrimitiveKind::Float, "0")).to_string(), "0f32");
        assert_eq!(emit_const_prim(&mk_const(PrimitiveKind::Double, "42")).to_string(), "42f64");
    }

    #[test]
    #[should_panic(expected = "invalid or non-finite float constant")]
    fn const_prim_rejects_f32_overflow() {
        let def = PrimitiveTypeDef {
            name: "F".into(),
            primitive: PrimitiveKind::Float,
            length: 1,
            presence: Presence::Constant,
            const_value: Some("1e300".into()),
            character_encoding: None,
            min_value: None,
            max_value: None,
            null_value: None,
        };
        let _ = emit_const_prim(&def);
    }

    #[test]
    #[should_panic(expected = "invalid or non-finite float constant")]
    fn const_prim_rejects_nan_float() {
        let def = PrimitiveTypeDef {
            name: "F".into(),
            primitive: PrimitiveKind::Float,
            length: 1,
            presence: Presence::Constant,
            const_value: Some("NaN".into()),
            character_encoding: None,
            min_value: None,
            max_value: None,
            null_value: None,
        };
        let _ = emit_const_prim(&def);
    }

    #[test]
    #[should_panic(expected = "invalid char constant")]
    fn const_prim_rejects_multibyte_char() {
        let def = PrimitiveTypeDef {
            name: "BadChar".into(),
            primitive: PrimitiveKind::Char,
            length: 1,
            presence: Presence::Constant,
            const_value: Some("65".into()),
            character_encoding: Some("US-ASCII".into()),
            min_value: None,
            max_value: None,
            null_value: None,
        };
        let _ = emit_const_prim(&def);
    }

    #[test]
    #[should_panic(expected = "invalid SBE constant")]
    fn const_prim_rejects_bad_int_literal() {
        let def = PrimitiveTypeDef {
            name: "BadInt".into(),
            primitive: PrimitiveKind::Uint16,
            length: 1,
            presence: Presence::Constant,
            const_value: Some("not_a_number".into()),
            character_encoding: None,
            min_value: None,
            max_value: None,
            null_value: None,
        };
        let _ = emit_const_prim(&def);
    }

    #[test]
    fn adapter_repeating_groups_follow_xml_wire_order_and_skip_rules() {
        let reg = test_reg(base_xml());
        let mut d = base_discovered();
        // Handler binds groupB and trailing (so groupA must be skipped O(1) first, then groupB decoded, then groupC recursively skipped before trailing!)
        d.handlers.insert(
            "GrpHandler".into(),
            HandlerOrTargetSpec {
                package: "dom".into(),
                type_name: "GrpHandler".into(),
                methods: vec![
                    MessageMethodSpec {
                        message_fqn: "p.Complex".into(),
                        method_name: "on_complex".into(),
                        params: vec![
                            ParamSpec {
                                name: "trailing".into(),
                                ty_str: "&[u8]".into(),
                                ty: syn::parse_str("&[u8]").unwrap(),
                                sbe_path: None,
                                is_self_path: false,
                            },
                            ParamSpec {
                                name: "group_b".into(),
                                ty_str: "Vec<u64>".into(),
                                ty: syn::parse_str("Vec<u64>").unwrap(),
                                sbe_path: None,
                                is_self_path: false,
                            },
                        ],
                        return_ty_str: None,
                        return_ty: None,
                    },
                    MessageMethodSpec {
                        message_fqn: "p.GroupOnly".into(),
                        method_name: "on_group_only".into(),
                        params: vec![ParamSpec {
                            name: "group_a".into(),
                            ty_str: "Vec<u32>".into(),
                            ty: syn::parse_str("Vec<u32>").unwrap(),
                            sbe_path: None,
                            is_self_path: false,
                        }],
                        return_ty_str: None,
                        return_ty: None,
                    },
                ],
            },
        );
        let plan = plan_adapter(
            AdapterConfig {
                trait_name: "GrpAdapter".into(),
                handler_classes: vec!["GrpHandler".into()],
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
        .unwrap();
        let tokens = emit_adapter_trait(&plan);
        syn::parse2::<syn::ItemTrait>(tokens.clone()).expect("adapter trait must parse");
        let code = tokens.to_string();
        // Flat groupA skips in O(1) with checked_mul, version gate >= 2u16, and customDim offsets (+2, +0)
        let ver_pos = code.find("if header . version >= 2u16").expect("groupA version gate");
        assert!(
            code.contains("read_u32_le (msg_slice , cursor + 2usize)")
                && code.contains("read_u8 (msg_slice , cursor + 0usize)"),
            "customDim offsets missing: {code}"
        );
        let mul_pos = code.find("checked_mul").expect("flat groupA O(1) checked_mul");
        let map_b_pos = code.find("self . map_on_complex_group_b").expect("bound groupB decode");
        let loop_c_pos = code.find("for _ in 0 ..").expect("nested groupC loop skip");
        assert!(code.contains("if cursor == __skip_iter_start_"), "zero-progress guard missing: {code}");
        let vd_pos = code.find("__var_data_0_slice").expect("trailing varData decode");
        assert!(ver_pos < mul_pos && mul_pos < map_b_pos && map_b_pos < loop_c_pos && loop_c_pos < vd_pos, "wrong XML wire order in adapter: {code}");
        // In GroupOnly (no data_fields, only groupA bound), trailing unbound groupB is omitted!
        let group_only_arm = code
            .split_once("(10u16 , 2u16) =>")
            .expect("GroupOnly match arm")
            .1;
        assert!(!group_only_arm.contains("map_on_group_only_group_b"), "trailing groupB should be omitted");
        assert!(!group_only_arm.contains("__skip_num_"), "unexpected skip in GroupOnly arm: {group_only_arm}");
    }

    #[test]
    fn proxy_repeating_groups_emit_length_method_and_xml_wire_order() {
        let reg = test_reg(base_xml());
        let mut d = base_discovered();
        d.handlers.insert(
            "GrpSender".into(),
            HandlerOrTargetSpec {
                package: "dom".into(),
                type_name: "GrpSender".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "p.Complex".into(),
                    method_name: "send_complex".into(),
                    params: vec![
                        ParamSpec {
                            name: "trailing".into(),
                            ty_str: "&[u8]".into(),
                            ty: syn::parse_str("&[u8]").unwrap(),
                            sbe_path: None,
                            is_self_path: false,
                        },
                        ParamSpec {
                            name: "group_b".into(),
                            ty_str: "Vec<u64>".into(),
                            ty: syn::parse_str("Vec<u64>").unwrap(),
                            sbe_path: None,
                            is_self_path: false,
                        },
                    ],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );
        let plan = plan_proxy(
            ProxyConfig {
                trait_name: "GrpProxy".into(),
                target_classes: vec!["GrpSender".into()],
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
        let tokens = emit_proxy_trait(&plan, &d);
        syn::parse2::<syn::ItemTrait>(tokens.clone()).expect("proxy trait must parse");
        let code = tokens.to_string();
        assert!(
            code.contains("fn encoded_length_send_complex_group_b (& self , param : & Vec < u64 >) -> usize"),
            "encoded_length method missing: {code}"
        );
        let total_len_stmt = code
            .split_once("let __total_len =")
            .expect("__total_len statement missing")
            .1
            .split_once(';')
            .expect("__total_len terminator missing")
            .0;
        assert!(
            total_len_stmt.contains("6usize") && total_len_stmt.contains("checked_add"),
            "unbound groupA 6 bytes & checked_add must be in __total_len: {total_len_stmt}"
        );
        assert!(
            code.contains("let __grp_val_0 = group_b ;"),
            "single bound group binding missing: {code}"
        );
        assert!(
            code.contains("write_u32_le"),
            "unbound groupA blockLength write_u32_le missing: {code}"
        );
        let fill_a_pos = code.find("fill (0)").expect("unbound group header fill");
        let enc_b_pos = code.find("self . encode_send_complex_group_b (__dst , & mut __var_cursor , __grp_val_0)").expect("bound groupB encode");
        let assert_b_pos = code.find("assert_eq ! (__var_cursor . checked_sub (__grp_start)").expect("groupB length assert");
        let fill_c_pos = code.rfind("fill (0)").expect("unbound groupC header fill");
        let vd_pos = code.find("copy_from_slice (__proxy_vd_0)").expect("varData write after groups");
        assert!(
            fill_a_pos < enc_b_pos && enc_b_pos < assert_b_pos && assert_b_pos < fill_c_pos && fill_c_pos < vd_pos,
            "proxy wire order mismatch: {code}"
        );
    }
}
