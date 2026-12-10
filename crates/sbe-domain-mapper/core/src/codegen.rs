use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::Type;

use crate::discovery::{DataViewFactorySpec, DiscoveredElements, DomainFactoryKind};
use crate::mapper::{
    normalize_ident, strip_get_prefix, strip_raw_prefix, strip_ref_prefix, to_snake_case,
    AdapterPlan, BoundLeaf, BoundParam, ConverterCall, FixedArrayRepr, OfferStrategy, ProxyPlan,
};
use crate::schema::{
    fits_primitive, is_ascii_encoding, ByteOrder, GroupField, MessageField, MessageHeaderLayout,
    MessageSchema, Presence, PrimitiveKind, PrimitiveTypeDef, TypeRef,
};

fn make_ident(raw: &str) -> syn::Ident {
    let clean = strip_raw_prefix(raw);
    syn::parse_str::<syn::Ident>(raw).unwrap_or_else(|_| format_ident!("r#{}", clean))
}

fn parse_path_or_compile_error(raw: &str, kind: &str) -> Result<syn::Path, TokenStream> {
    syn::parse_str::<syn::Path>(raw).map_err(|e| {
        let msg = format!("invalid {kind} Rust path '{raw}': {e}");
        quote!(::core::compile_error!(#msg))
    })
}

fn parse_type_or_compile_error(raw: &str, kind: &str) -> Result<Type, TokenStream> {
    syn::parse_str::<Type>(raw).map_err(|e| {
        let msg = format!("invalid {kind} Rust type '{raw}': {e}");
        quote!(::core::compile_error!(#msg))
    })
}

fn check_cursor_bounds(cursor_expr: TokenStream, add_expr: TokenStream) -> TokenStream {
    quote! {
        match (#cursor_expr).checked_add(#add_expr) {
            ::core::option::Option::Some(__end) if __end <= msg_slice.len() => {}
            _ => return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun),
        }
    }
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

fn collect_instance_owners(bindings: &[BoundParam], out: &mut BTreeSet<String>) {
    fn record(out: &mut BTreeSet<String>, has_self: bool, owner: &Option<String>) {
        if has_self {
            if let Some(p) = owner {
                out.insert(p.clone());
            }
        }
    }
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::PrimitiveBlock {
                converter: Some(conv),
                ..
            } => record(out, conv.has_self_receiver, &conv.owner_type_path),
            BoundLeaf::FixedArray {
                converter,
                view_factory,
                ..
            }
            | BoundLeaf::VarData {
                converter,
                view_factory,
                ..
            } => {
                if let Some(conv) = converter {
                    record(out, conv.has_self_receiver, &conv.owner_type_path);
                }
                if let Some(vf) = view_factory {
                    record(out, vf.has_self_receiver, &vf.owner_type_path);
                }
            }
            BoundLeaf::CompositeFactory {
                factory, bindings, ..
            }
            | BoundLeaf::SelfMessageFactory { factory, bindings } => {
                record(out, factory.has_self_receiver, &factory.owner_type_path);
                collect_instance_owners(bindings, out);
            }
            _ => {}
        }
    }
}

fn instance_helper_ident(owner_type_path: &str) -> syn::Ident {
    format_ident!("instance_{}", to_snake_case(owner_type_path))
}

fn is_standard_header(hdr: &MessageHeaderLayout) -> bool {
    *hdr == MessageHeaderLayout::standard(hdr.byte_order)
}

fn version_cmp_lit(sv: u16, hdr_ver_is_u16: bool) -> TokenStream {
    if hdr_ver_is_u16 {
        quote!(#sv)
    } else {
        quote!(#sv as _)
    }
}

fn emit_null_value_expr(def: &PrimitiveTypeDef, kind: PrimitiveKind) -> Option<TokenStream> {
    if kind == PrimitiveKind::Float {
        Some(quote!(::core::primitive::f32::NAN))
    } else if kind == PrimitiveKind::Double {
        Some(quote!(::core::primitive::f64::NAN))
    } else {
        def.effective_null()
            .filter(|&nv| nv != 0)
            .map(|nv| {
                let lit = int_lit(nv, kind);
                quote!(#lit)
            })
    }
}

fn emit_conv_arg_adapter(val: TokenStream, expected_is_ref: bool, conv: &ConverterCall) -> TokenStream {
    if !expected_is_ref && conv.takes_ref {
        quote!(&(#val))
    } else if expected_is_ref && !conv.takes_ref {
        quote!(*(#val))
    } else {
        val
    }
}

fn emit_conv_call(conv: &ConverterCall, arg_expr: TokenStream, deref_output: bool) -> TokenStream {
    let raw_call = if conv.has_self_receiver {
        let inst_fn = instance_helper_ident(conv.owner_type_path.as_deref().unwrap_or("owner"));
        let m_ident = make_ident(conv.fn_path.rsplit("::").next().unwrap_or(&conv.fn_path));
        quote!(self.#inst_fn().#m_ident(#arg_expr))
    } else {
        let conv_path: syn::Path = match parse_path_or_compile_error(&conv.fn_path, "converter") {
            Ok(p) => p,
            Err(err) => return err,
        };
        quote!(#conv_path(#arg_expr))
    };
    if deref_output && conv.returns_ref {
        quote! { *(#raw_call) }
    } else {
        raw_call
    }
}

fn emit_adapter_conv(
    conv: &ConverterCall,
    arg_expr: TokenStream,
    param_is_ref: bool,
    next_tmp: &mut usize,
    stmts: &mut Vec<TokenStream>,
) -> TokenStream {
    if !conv.returns_ref && param_is_ref {
        let call = emit_conv_call(conv, arg_expr, false);
        let tid = *next_tmp;
        *next_tmp += 1;
        let tmp_ident = format_ident!("__conv_stage_{tid}");
        stmts.push(quote!(let #tmp_ident = #call;));
        quote!(&#tmp_ident)
    } else {
        emit_conv_call(conv, arg_expr, !param_is_ref)
    }
}

fn emit_wrap_data_view(vf: &DataViewFactorySpec, slice_tokens: TokenStream) -> TokenStream {
    let ctor = if vf.has_self_receiver {
        let inst_fn = instance_helper_ident(vf.owner_type_path.as_deref().unwrap_or("owner"));
        let m_ident = make_ident(vf.fn_path.rsplit("::").next().unwrap_or(&vf.fn_path));
        quote!(self.#inst_fn().#m_ident())
    } else {
        let view_fn: syn::Path =
            match parse_path_or_compile_error(&vf.fn_path, "data_view_factory") {
                Ok(p) => p,
                Err(err) => return err,
            };
        if vf.is_struct_default {
            quote!(#view_fn::default())
        } else {
            quote!(#view_fn())
        }
    };
    let wrap_call = if vf.borrows_buffer {
        quote!(::sbe_domain_mapper::DataViewRef::wrap_ref(&mut __v, #slice_tokens, 0, #slice_tokens.len()))
    } else {
        quote!(::sbe_domain_mapper::DataView::wrap(&mut __v, #slice_tokens, 0, #slice_tokens.len()))
    };
    quote! {
        let mut __v = #ctor;
        #wrap_call;
        __v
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
    hdr_ver_is_u16: bool,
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
        check_cursor_bounds(quote!(cursor), quote!(#dim_len))
    } else {
        quote!()
    };
    let check_entry = if prevent_overruns {
        check_cursor_bounds(quote!(cursor), quote!(#blk_var))
    } else {
        quote!()
    };
    let nested_groups: Vec<TokenStream> = g
        .groups
        .iter()
        .map(|ng| emit_skip_group(ng, byte_order, hdr_ver_is_u16, prevent_overruns, next_tmp))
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
                check_cursor_bounds(quote!(cursor), quote!(#len_size))
            } else {
                quote!()
            };
            let c2 = if prevent_overruns {
                check_cursor_bounds(quote!(cursor), quote!(#len_var))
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
                quote! { if (header.version as u64) >= (#sv as u64) { #body } }
            } else {
                body
            }
        })
        .collect();
    let skip_body = if g.groups.is_empty() && g.data_fields.is_empty() {
        let total_var = format_ident!("__skip_total_{id}");
        let advance = if prevent_overruns {
            let chk = check_cursor_bounds(quote!(cursor), quote!(#total_var));
            quote! {
                let Some(#total_var) = #num_var.checked_mul(#blk_var) else {
                    return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
                };
                #chk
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
        let sv = version_cmp_lit(g.since_version, hdr_ver_is_u16);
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
        match parse_type_or_compile_error(h_ty, "handler") {
            Ok(h_ty_parsed) => {
                let accessor = format_ident!("handler_{}", h_snake);
                required_methods.push(quote! {
                    fn #accessor(&mut self) -> &mut #h_ty_parsed;
                });
            }
            Err(err) => required_methods.push(quote!(#err;)),
        }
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

    let mut emitted_aux = BTreeSet::new();
    let mut short_enum_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_edef, espec, _bo, _ty) in plan.used_enums.values() {
        *short_enum_counts.entry(espec.enum_name.clone()).or_insert(0) += 1;
    }

    let enum_helper_snake = |enum_key: &str, espec: &crate::discovery::EnumMappingSpec| -> String {
        if short_enum_counts.get(&espec.enum_name).copied().unwrap_or(0) > 1 {
            to_snake_case(enum_key)
        } else {
            to_snake_case(&espec.enum_name)
        }
    };

    for (enum_key, (edef, espec, _bo, ety)) in &plan.used_enums {
        let snake = enum_helper_snake(enum_key, espec);
        let null_fn = format_ident!("map_{}_null_val", snake);
        let unk_fn = format_ident!("map_{}_unknown", snake);
        let prim_ty: Type = syn::parse_str(edef.encoding.rust_ident()).unwrap();
        required_methods.push(quote! {
            fn #null_fn(&mut self) -> #ety;
            fn #unk_fn(&mut self, raw: #prim_ty) -> #ety;
        });
    }

    let mut instance_owners = BTreeSet::new();
    for mapped in &plan.messages {
        collect_instance_owners(&mapped.bindings, &mut instance_owners);
    }
    for owner_path in &instance_owners {
        let inst_fn = instance_helper_ident(owner_path);
        match parse_type_or_compile_error(owner_path, "owner") {
            Ok(owner_ty) => required_methods.push(quote! {
                fn #inst_fn(&self) -> &#owner_ty;
            }),
            Err(err) => required_methods.push(quote!(#err;)),
        }
    }

    let mut method_name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for mapped in &plan.messages {
        *method_name_counts
            .entry(mapped.method.method_name.clone())
            .or_insert(0) += 1;
    }

    let hdr_layout = &plan.header_layout;
    let hdr_len = hdr_layout.byte_len;
    let hdr_standard = is_standard_header(hdr_layout);
    let hdr_ver_is_u16 = hdr_layout.version.kind == PrimitiveKind::Uint16;

    let mut match_arms = Vec::new();

    for mapped in &plan.messages {
        let byte_order = mapped.schema.byte_order;
        let msg_snake = if method_name_counts
            .get(&mapped.method.method_name)
            .copied()
            .unwrap_or(0)
            > 1
        {
            format!(
                "{}_{}",
                to_snake_case(&mapped.handler_type_name),
                to_snake_case(&mapped.method.method_name)
            )
        } else {
            to_snake_case(&mapped.method.method_name)
        };
        let h_snake = to_snake_case(&mapped.handler_type_name);
        let accessor = format_ident!("handler_{}", h_snake);
        let handler_method = make_ident(&mapped.method.method_name);

        let mut unmapped_totals = BTreeMap::new();
        count_unmapped_names(&mapped.bindings, &mut unmapped_totals);
        let mut unmapped_occ_req = BTreeMap::new();
        collect_adapter_required_methods(
            &msg_snake,
            &mapped.bindings,
            &unmapped_totals,
            &mut unmapped_occ_req,
            &mut emitted_aux,
            &mut required_methods,
        );

        let mut next_tmp = 0usize;
        let mut grp_vars: BTreeMap<String, syn::Ident> = BTreeMap::new();
        let mut decode_stmts = Vec::new();
        let hdr_len_expr = if hdr_standard {
            quote!(::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH)
        } else {
            quote!(#hdr_len)
        };
        // Cursor starts at start of var-length section (after header + acting_block_length)
        if prevent_overruns {
            decode_stmts.push(quote! {
                let __block_end: usize = (#hdr_len_expr)
                    .checked_add(header.block_length as usize)
                    .filter(|&e| e <= msg_slice.len())
                    .ok_or(::sbe_domain_mapper::SbeError::BufferOverrun)?;
                let mut cursor: usize = __block_end;
                let _ = (&__block_end, &cursor);
            });
        } else {
            decode_stmts.push(quote! {
                let __block_end: usize = (#hdr_len_expr).saturating_add(header.block_length as usize);
                let mut cursor: usize = __block_end;
                let _ = (&__block_end, &cursor);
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
                if g.since_version > 0 {
                    let absent_fn = format_ident!("absent_{}_{}", msg_snake, to_snake_case(&g.name));
                    let sv_cmp = version_cmp_lit(g.since_version, hdr_ver_is_u16);
                    decode_stmts.push(quote! {
                        let #var_ident = if header.version >= #sv_cmp {
                            self.#fn_ident(msg_slice, &mut cursor)
                        } else {
                            self.#absent_fn()
                        };
                    });
                } else {
                    decode_stmts.push(quote! {
                        let #var_ident = self.#fn_ident(msg_slice, &mut cursor);
                    });
                }
                grp_vars.insert(g.name.clone(), var_ident);
            } else {
                decode_stmts.push(emit_skip_group(
                    g,
                    byte_order,
                    hdr_ver_is_u16,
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
                check_cursor_bounds(quote!(cursor), quote!(#len_size))
            } else {
                quote!()
            };
            let check_payload = if prevent_overruns {
                check_cursor_bounds(quote!(cursor), quote!(#len_var))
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
                let sv_cmp = version_cmp_lit(df.since_version, hdr_ver_is_u16);
                var_data_stmts.push(quote! {
                    let #slice_var: &[u8] = if header.version < #sv_cmp {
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
        if !mapped.schema.data_fields.is_empty() || needed > 0 {
            decode_stmts.push(quote! { let _ = cursor; });
        }

        let mut unmapped_occ_call = BTreeMap::new();
        let mut call_args = Vec::new();
        for (pidx, bp) in mapped.bindings.iter().enumerate() {
            let var_ident = format_ident!("__arg_{pidx}_{}", to_snake_case(&bp.param_name));
            let expr = emit_decode_binding(
                &msg_snake,
                hdr_len_expr.clone(),
                hdr_ver_is_u16,
                bp,
                check_ranges,
                prevent_overruns,
                &mut next_tmp,
                &grp_vars,
                &short_enum_counts,
                &unmapped_totals,
                &mut unmapped_occ_call,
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

        let (sch_pat, tpl_pat) = if hdr_standard {
            let sid = mapped.schema.schema_id;
            let tid = mapped.schema.id;
            (quote!(#sid), quote!(#tid))
        } else {
            let sid = int_lit(mapped.schema.schema_id as i128, PrimitiveKind::Uint64);
            let tid = int_lit(mapped.schema.id as i128, PrimitiveKind::Uint64);
            (quote!(#sid), quote!(#tid))
        };

        match_arms.push(quote! {
            (#sch_pat, #tpl_pat) => {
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
        let min_len = if hdr_standard {
            quote!(::sbe_domain_mapper::SbeMessageHeader::ENCODED_LENGTH)
        } else {
            quote!(#hdr_len)
        };
        quote! {
            match offset.checked_add(length) {
                ::core::option::Option::Some(__end) if __end <= buffer.len() && length >= #min_len => {}
                _ => return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun),
            }
        }
    } else {
        quote!()
    };

    let header_decode_stmt = if hdr_standard {
        let call = match hdr_layout.byte_order {
            ByteOrder::BigEndian => quote!(::sbe_domain_mapper::SbeMessageHeader::decode_be(msg_slice)?),
            ByteOrder::LittleEndian => quote!(::sbe_domain_mapper::SbeMessageHeader::decode_le(msg_slice)?),
        };
        quote!(let header = #call;)
    } else {
        let bo = hdr_layout.byte_order;
        let bo_read_blk = emit_read_usize_expr(
            hdr_layout.block_length.kind,
            bo,
            quote!(msg_slice),
            {
                let off = hdr_layout.block_length.offset;
                quote!(#off)
            },
            prevent_overruns,
        );
        let read_tpl = {
            let off = hdr_layout.template_id.offset;
            emit_read_prim_expr(hdr_layout.template_id.kind, bo, quote!(msg_slice), quote!(#off))
        };
        let read_sch = {
            let off = hdr_layout.schema_id.offset;
            emit_read_prim_expr(hdr_layout.schema_id.kind, bo, quote!(msg_slice), quote!(#off))
        };
        let read_ver = {
            let off = hdr_layout.version.offset;
            emit_read_prim_expr(hdr_layout.version.kind, bo, quote!(msg_slice), quote!(#off))
        };
        let ver_ty = if hdr_ver_is_u16 { quote!(u16) } else { quote!(u64) };
        let ver_expr = if hdr_ver_is_u16 {
            quote!(#read_ver)
        } else {
            quote!((#read_ver) as u64)
        };
        quote! {
            if msg_slice.len() < #hdr_len {
                return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun);
            }
            struct __SbeCustomHeader {
                block_length: usize,
                template_id: u64,
                schema_id: u64,
                version: #ver_ty,
            }
            let header = __SbeCustomHeader {
                block_length: #bo_read_blk,
                template_id: (#read_tpl) as u64,
                schema_id: (#read_sch) as u64,
                version: #ver_expr,
            };
        }
    };

    quote! {
        pub trait #trait_ident {
            #(#required_methods)*

            fn on_fragment<'a>(
                &mut self,
                buffer: &'a [u8],
                offset: usize,
                length: usize,
            ) -> ::core::result::Result<#ret_ty, ::sbe_domain_mapper::SbeError> {
                #overrun_header_check
                let msg_slice: &'a [u8] = &buffer[offset..offset + length];
                #header_decode_stmt
                match (header.schema_id, header.template_id) {
                    #(#match_arms)*
                    #default_arm
                }
            }
        }
    }
}

fn count_unmapped_names(bindings: &[BoundParam], counts: &mut BTreeMap<String, usize>) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::Unmapped { param_name, .. } => {
                *counts.entry(param_name.clone()).or_insert(0) += 1;
            }
            BoundLeaf::CompositeFactory { bindings: sub, .. }
            | BoundLeaf::SelfMessageFactory { bindings: sub, .. } => {
                count_unmapped_names(sub, counts);
            }
            _ => {}
        }
    }
}

fn next_unmapped_fn_name(
    prefix: &str,
    msg_snake: &str,
    param_name: &str,
    totals: &BTreeMap<String, usize>,
    occ_map: &mut BTreeMap<String, usize>,
) -> String {
    let occ = occ_map.entry(param_name.to_string()).or_insert(0);
    let idx = *occ;
    *occ += 1;
    let p_snake = to_snake_case(param_name);
    if totals.get(param_name).copied().unwrap_or(0) > 1 && idx > 0 {
        format!("{prefix}_{msg_snake}_{p_snake}_{idx}")
    } else {
        format!("{prefix}_{msg_snake}_{p_snake}")
    }
}

fn collect_adapter_required_methods(
    msg_snake: &str,
    bindings: &[BoundParam],
    unmapped_totals: &BTreeMap<String, usize>,
    unmapped_occ: &mut BTreeMap<String, usize>,
    emitted_aux: &mut BTreeSet<String>,
    required_methods: &mut Vec<TokenStream>,
) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::RepeatingGroup {
                group_name,
                since_version,
                target_ty,
            } => {
                let g_snake = to_snake_case(group_name);
                let fn_name = format!("map_{}_{}", msg_snake, g_snake);
                if emitted_aux.insert(fn_name.clone()) {
                    let fn_ident = format_ident!("{fn_name}");
                    required_methods.push(quote! {
                        fn #fn_ident(&mut self, msg_slice: &[u8], cursor: &mut usize) -> #target_ty;
                    });
                }
                if *since_version > 0 {
                    let absent_name = format!("absent_{}_{}", msg_snake, g_snake);
                    if emitted_aux.insert(absent_name.clone()) {
                        let absent_ident = format_ident!("{absent_name}");
                        required_methods.push(quote! {
                            fn #absent_ident(&mut self) -> #target_ty;
                        });
                    }
                }
            }
            BoundLeaf::Unmapped {
                param_name,
                target_ty,
            } => {
                let fn_name = next_unmapped_fn_name(
                    "supply",
                    msg_snake,
                    param_name,
                    unmapped_totals,
                    unmapped_occ,
                );
                if emitted_aux.insert(fn_name.clone()) {
                    let fn_ident = format_ident!("{fn_name}");
                    required_methods.push(quote! {
                        fn #fn_ident(&mut self, msg_slice: &[u8], block_offset: usize) -> #target_ty;
                    });
                }
            }
            BoundLeaf::CompositeFactory { bindings: sub, .. }
            | BoundLeaf::SelfMessageFactory { bindings: sub, .. } => {
                collect_adapter_required_methods(
                    msg_snake,
                    sub,
                    unmapped_totals,
                    unmapped_occ,
                    emitted_aux,
                    required_methods,
                );
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_decode_binding(
    msg_snake: &str,
    hdr_len_expr: TokenStream,
    hdr_ver_is_u16: bool,
    bp: &BoundParam,
    check_ranges: bool,
    prevent_overruns: bool,
    next_tmp: &mut usize,
    grp_vars: &BTreeMap<String, syn::Ident>,
    short_enum_counts: &BTreeMap<String, usize>,
    unmapped_totals: &BTreeMap<String, usize>,
    unmapped_occ: &mut BTreeMap<String, usize>,
    stmts: &mut Vec<TokenStream>,
) -> TokenStream {
    let param_is_ref = bp.param_ty_str.trim_start().starts_with('&');

    match &bp.binding {
        BoundLeaf::PrimitiveBlock {
            offset,
            since_version,
            def,
            byte_order,
            converter,
            is_bitset,
            ..
        } => {
            let abs_off = quote!(#hdr_len_expr + #offset);
            let read_expr = emit_decode_primitive(
                *since_version,
                hdr_ver_is_u16,
                &hdr_len_expr,
                def,
                *byte_order,
                abs_off,
                check_ranges && !*is_bitset,
                prevent_overruns,
            );
            if let Some(conv) = converter {
                let arg_expr = emit_conv_arg_adapter(read_expr, false, conv);
                emit_adapter_conv(conv, arg_expr, param_is_ref, next_tmp, stmts)
            } else {
                read_expr
            }
        }
        BoundLeaf::FixedArray {
            offset,
            since_version,
            def,
            byte_order,
            repr,
            const_bytes,
            as_string,
            as_owned_string,
            as_owned_vec,
            view_factory,
            converter,
            ..
        } => {
            let abs_off = quote!(#hdr_len_expr + #offset);
            if let Some(bytes) = const_bytes {
                if let Some(vf) = view_factory {
                    let lits = bytes.iter().map(|b| proc_macro2::Literal::u8_suffixed(*b));
                    let wrap_view = emit_wrap_data_view(vf, quote!(__bytes));
                    return quote! {{
                        let __bytes: &[u8] = &[#(#lits),*];
                        #wrap_view
                    }};
                }
                if *as_string {
                    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                    let s = ::core::str::from_utf8(&bytes[..end]).unwrap_or("");
                    return if *as_owned_string {
                        quote!(#s.to_string())
                    } else if let Some(conv) = converter {
                        emit_adapter_conv(conv, quote!(#s), param_is_ref, next_tmp, stmts)
                    } else {
                        quote!(#s)
                    };
                }
                let lits: Vec<_> = bytes
                    .iter()
                    .map(|b| proc_macro2::Literal::u8_suffixed(*b))
                    .collect();
                return match repr {
                    FixedArrayRepr::ByteArray(_) => quote!([#(#lits),*]),
                    FixedArrayRepr::ByteArrayRef(_) => {
                        let tid = *next_tmp;
                        *next_tmp += 1;
                        let tmp_ident = format_ident!("__const_arr_{tid}");
                        stmts.push(quote!(let #tmp_ident = [#(#lits),*];));
                        quote!(&#tmp_ident)
                    }
                    FixedArrayRepr::OwnedBytes => quote!([#(#lits),*].to_vec()),
                    _ => {
                        let slice_expr = quote!(&[#(#lits),*] as &[u8]);
                        if let Some(conv) = converter {
                            emit_adapter_conv(conv, slice_expr, param_is_ref, next_tmp, stmts)
                        } else {
                            slice_expr
                        }
                    }
                };
            }

            match repr {
                FixedArrayRepr::PrimArray(kind, _)
                | FixedArrayRepr::PrimArrayRef(kind, _)
                | FixedArrayRepr::PrimVec(kind) => {
                    let elem_sz = kind.byte_len();
                    let count = def.length;
                    let total_len = elem_sz * count;
                    let elem_ty: Type = syn::parse_str(kind.rust_ident()).unwrap();
                    let absent_elem = if let Some(nv) = def.effective_null() {
                        let lit = int_lit(nv, *kind);
                        quote!(#lit)
                    } else if *kind == PrimitiveKind::Float {
                        quote!(::core::primitive::f32::NAN)
                    } else if *kind == PrimitiveKind::Double {
                        quote!(::core::primitive::f64::NAN)
                    } else {
                        let lit = int_lit(0, *kind);
                        quote!(#lit)
                    };
                    let sv = *since_version;
                    let read_elem = emit_read_prim_expr(
                        *kind,
                        *byte_order,
                        quote!(msg_slice),
                        quote!(#abs_off + __i * #elem_sz),
                    );
                    let range_check = if check_ranges && kind.is_integer() {
                        emit_int_range_guard(def, false)
                    } else {
                        quote!()
                    };
                    let check_slice = if prevent_overruns {
                        check_cursor_bounds(abs_off.clone(), quote!(#total_len))
                    } else {
                        quote!()
                    };
                    let check_blk = if prevent_overruns {
                        quote! {
                            match (#abs_off).checked_add(#total_len) {
                                ::core::option::Option::Some(__end) if __end <= __block_end => {}
                                _ => return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun),
                            }
                        }
                    } else {
                        quote!()
                    };
                    let decode_arr = if matches!(repr, FixedArrayRepr::PrimVec(_)) {
                        let live_body = quote! {{
                            #check_blk
                            #check_slice
                            let mut __out = ::std::vec::Vec::with_capacity(#count);
                            for __i in 0..#count {
                                let __v: #elem_ty = #read_elem;
                                #range_check
                                __out.push(__v);
                            }
                            __out
                        }};
                        if sv == 0 {
                            live_body
                        } else {
                            let sv_cmp = version_cmp_lit(sv, hdr_ver_is_u16);
                            quote! {{
                                if header.version < #sv_cmp {
                                    ::std::vec::Vec::new()
                                } else {
                                    #live_body
                                }
                            }}
                        }
                    } else {
                        let live_body = quote! {{
                            #check_blk
                            #check_slice
                            let mut __out = [#absent_elem; #count];
                            for __i in 0..#count {
                                let __v: #elem_ty = #read_elem;
                                #range_check
                                __out[__i] = __v;
                            }
                            __out
                        }};
                        let arr_expr = if sv == 0 {
                            live_body
                        } else {
                            let sv_cmp = version_cmp_lit(sv, hdr_ver_is_u16);
                            quote! {{
                                if header.version < #sv_cmp {
                                    [#absent_elem; #count]
                                } else {
                                    #live_body
                                }
                            }}
                        };
                        if matches!(repr, FixedArrayRepr::PrimArrayRef(_, _)) {
                            let tid = *next_tmp;
                            *next_tmp += 1;
                            let tmp_ident = format_ident!("__arr_stage_{tid}");
                            stmts.push(quote!(let #tmp_ident = #arr_expr;));
                            quote!(&#tmp_ident)
                        } else {
                            arr_expr
                        }
                    };
                    return decode_arr;
                }
                FixedArrayRepr::ByteArray(count) | FixedArrayRepr::ByteArrayRef(count) => {
                    let n = *count;
                    let raw_expr = emit_decode_fixed_bytes(
                        *since_version,
                        hdr_ver_is_u16,
                        &hdr_len_expr,
                        n,
                        abs_off,
                        prevent_overruns,
                        *byte_order,
                    );
                    let arr_expr = quote! {{
                        let __src = #raw_expr;
                        let mut __out = [0u8; #n];
                        let __copy_len = __src.len().min(#n);
                        __out[..__copy_len].copy_from_slice(&__src[..__copy_len]);
                        __out
                    }};
                    return if matches!(repr, FixedArrayRepr::ByteArrayRef(_)) {
                        let tid = *next_tmp;
                        *next_tmp += 1;
                        let tmp_ident = format_ident!("__byte_arr_stage_{tid}");
                        stmts.push(quote!(let #tmp_ident = #arr_expr;));
                        quote!(&#tmp_ident)
                    } else {
                        arr_expr
                    };
                }
                _ => {}
            }

            let total_len = def.byte_len();
            let raw_expr = emit_decode_fixed_bytes(
                *since_version,
                hdr_ver_is_u16,
                &hdr_len_expr,
                total_len,
                abs_off,
                prevent_overruns,
                *byte_order,
            );
            if let Some(vf) = view_factory {
                let wrap_view = emit_wrap_data_view(vf, quote!(__bytes));
                quote! {{
                    let __bytes = #raw_expr;
                    #wrap_view
                }}
            } else if *as_string {
                let ascii_chk = if def.is_ascii_char_text() {
                    quote! {
                        if !__raw[..__end].is_ascii() {
                            return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::InvalidUtf8);
                        }
                    }
                } else {
                    quote!()
                };
                let trimmed = quote! {{
                    let __raw = #raw_expr;
                    let __end = __raw.iter().position(|&b| b == 0).unwrap_or(__raw.len());
                    #ascii_chk
                    ::core::str::from_utf8(&__raw[..__end])
                        .map_err(|_| ::sbe_domain_mapper::SbeError::InvalidUtf8)?
                }};
                if *as_owned_string {
                    quote! { #trimmed.to_string() }
                } else if let Some(conv) = converter {
                    let arg_expr = emit_conv_arg_adapter(trimmed, true, conv);
                    emit_adapter_conv(conv, arg_expr, param_is_ref, next_tmp, stmts)
                } else {
                    trimmed
                }
            } else if *as_owned_vec {
                quote! { #raw_expr.to_vec() }
            } else if let Some(conv) = converter {
                let arg_expr = emit_conv_arg_adapter(raw_expr, true, conv);
                emit_adapter_conv(conv, arg_expr, param_is_ref, next_tmp, stmts)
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
            let abs_off = quote!(#hdr_len_expr + #offset);
            let read_prim =
                emit_read_prim_expr(*encoding, *byte_order, quote!(msg_slice), abs_off.clone());
            let end_off = encoding.byte_len();
            let live_body = if prevent_overruns {
                let slice_bound = check_cursor_bounds(abs_off, quote!(#end_off));
                quote! {{
                    match (#hdr_len_expr + #offset).checked_add(#end_off) {
                        ::core::option::Option::Some(__end) if __end <= __block_end => {}
                        _ => return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun),
                    }
                    #slice_bound
                    (((#read_prim) as u64) & (1u64 << #bit_index)) != 0
                }}
            } else {
                quote! {{
                    match (#hdr_len_expr + #offset).checked_add(#end_off) {
                        ::core::option::Option::Some(__end)
                            if __end <= __block_end && __end <= msg_slice.len() =>
                        {
                            (((#read_prim) as u64) & (1u64 << #bit_index)) != 0
                        }
                        _ => false,
                    }
                }}
            };
            if *since_version == 0 {
                live_body
            } else {
                let sv = version_cmp_lit(*since_version, hdr_ver_is_u16);
                quote! {{
                    if header.version < #sv {
                        false
                    } else {
                        #live_body
                    }
                }}
            }
        }
        BoundLeaf::EnumField {
            offset,
            since_version,
            const_enum_value,
            enum_def,
            enum_spec,
            byte_order,
            enum_ty,
        } => {
            let abs_off = quote!(#hdr_len_expr + #offset);
            let enum_key = if !enum_spec.type_path.is_empty() {
                enum_spec.type_path.as_str()
            } else {
                enum_spec.enum_name.as_str()
            };
            let snake = if short_enum_counts
                .get(&enum_spec.enum_name)
                .copied()
                .unwrap_or(0)
                > 1
            {
                to_snake_case(enum_key)
            } else {
                to_snake_case(&enum_spec.enum_name)
            };
            let null_fn = format_ident!("map_{}_null_val", snake);
            let unk_fn = format_ident!("map_{}_unknown", snake);
            let prim_ty: Type = syn::parse_str(enum_def.encoding.rust_ident()).unwrap();
            let null_arm = enum_def.null_value.map(|nv| {
                let lit = int_lit(nv, enum_def.encoding);
                quote! { #lit => self.#null_fn(), }
            });
            let case_arms: Vec<TokenStream> = enum_spec
                .variants
                .iter()
                .filter_map(|(var_name, explicit, has_fields)| {
                    if *has_fields
                        || (explicit.is_none() && var_name.eq_ignore_ascii_case("NullVal"))
                    {
                        return None;
                    }
                    let target_case = explicit.as_deref().unwrap_or(var_name.as_str());
                    let cdef = enum_def
                        .cases
                        .iter()
                        .find(|c| normalize_ident(&c.name) == normalize_ident(target_case))?;
                    let lit = int_lit(cdef.value, enum_def.encoding);
                    let v_ident = make_ident(var_name);
                    Some(quote! { #lit => #enum_ty::#v_ident, })
                })
                .collect();
            if let Some(cv) = const_enum_value {
                let cv_lit = int_lit(*cv, enum_def.encoding);
                return quote! {{
                    let __raw: #prim_ty = #cv_lit;
                    match __raw {
                        #null_arm
                        #(#case_arms)*
                        __other => self.#unk_fn(__other),
                    }
                }};
            }
            let read_prim = emit_read_prim_expr(
                enum_def.encoding,
                *byte_order,
                quote!(msg_slice),
                abs_off.clone(),
            );
            let end_off = enum_def.encoding.byte_len();
            let live_body = if prevent_overruns {
                let slice_check = check_cursor_bounds(abs_off, quote!(#end_off));
                quote! {{
                    match (#hdr_len_expr + #offset).checked_add(#end_off) {
                        ::core::option::Option::Some(__end) if __end <= __block_end => {}
                        _ => return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun),
                    }
                    #slice_check
                    let __raw: #prim_ty = #read_prim;
                    match __raw {
                        #null_arm
                        #(#case_arms)*
                        __other => self.#unk_fn(__other),
                    }
                }}
            } else {
                quote! {{
                    match (#hdr_len_expr + #offset).checked_add(#end_off) {
                        ::core::option::Option::Some(__end)
                            if __end <= __block_end && __end <= msg_slice.len() =>
                        {
                            let __raw: #prim_ty = #read_prim;
                            match __raw {
                                #null_arm
                                #(#case_arms)*
                                __other => self.#unk_fn(__other),
                            }
                        }
                        _ => self.#null_fn(),
                    }
                }}
            };
            if *since_version == 0 {
                live_body
            } else {
                let sv = version_cmp_lit(*since_version, hdr_ver_is_u16);
                quote! {{
                    if header.version < #sv {
                        self.#null_fn()
                    } else {
                        #live_body
                    }
                }}
            }
        }
        BoundLeaf::VarData {
            data_index,
            field,
            as_owned_string,
            as_bytes,
            as_owned_vec,
            view_factory,
            converter,
            ..
        } => {
            let slice_var = format_ident!("__var_data_{data_index}_slice");
            let str_expr = if field.is_text() {
                let ascii_chk = if is_ascii_encoding(field.character_encoding.as_deref()) {
                    quote! {
                        if !#slice_var.is_ascii() {
                            return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::InvalidUtf8);
                        }
                    }
                } else {
                    quote!()
                };
                quote! {{
                    #ascii_chk
                    ::core::str::from_utf8(#slice_var)
                        .map_err(|_| ::sbe_domain_mapper::SbeError::InvalidUtf8)?
                }}
            } else {
                quote! { #slice_var }
            };
            if let Some(vf) = view_factory {
                let wrap_view = emit_wrap_data_view(vf, quote!(#slice_var));
                quote! {{ #wrap_view }}
            } else if *as_owned_vec {
                quote! { #slice_var.to_vec() }
            } else if *as_bytes {
                if let Some(conv) = converter {
                    let arg_expr = emit_conv_arg_adapter(quote!(#slice_var), true, conv);
                    emit_adapter_conv(conv, arg_expr, param_is_ref, next_tmp, stmts)
                } else {
                    quote! { #slice_var }
                }
            } else if *as_owned_string {
                quote! { (#str_expr).to_string() }
            } else if let Some(conv) = converter {
                let arg_expr = emit_conv_arg_adapter(str_expr, true, conv);
                emit_adapter_conv(conv, arg_expr, param_is_ref, next_tmp, stmts)
            } else {
                str_expr
            }
        }
        BoundLeaf::CompositeFactory {
            factory, bindings, ..
        }
        | BoundLeaf::SelfMessageFactory { factory, bindings } => {
            let mut sub_args = Vec::new();
            let mut field_inits = Vec::new();
            for sub_bp in bindings.iter() {
                let id = *next_tmp;
                *next_tmp += 1;
                let sub_var = format_ident!("__sub_{id}_{}", to_snake_case(&sub_bp.param_name));
                let expr = emit_decode_binding(
                    msg_snake,
                    hdr_len_expr.clone(),
                    hdr_ver_is_u16,
                    sub_bp,
                    check_ranges,
                    prevent_overruns,
                    next_tmp,
                    grp_vars,
                    short_enum_counts,
                    unmapped_totals,
                    unmapped_occ,
                    stmts,
                );
                stmts.push(quote! { let #sub_var = #expr; });
                sub_args.push(quote!(#sub_var));
                let fname = make_ident(&sub_bp.param_name);
                field_inits.push(quote!(#fname: #sub_var));
            }
            match &factory.kind {
                DomainFactoryKind::StructFields => {
                    let path_str = factory
                        .output_ty_path
                        .as_deref()
                        .unwrap_or(&factory.output_ty_str);
                    match parse_path_or_compile_error(path_str, "domain_factory struct") {
                        Ok(spath) => quote! { #spath { #(#field_inits),* } },
                        Err(err) => err,
                    }
                }
                DomainFactoryKind::FreeFunction(fpath) => {
                    match parse_path_or_compile_error(fpath, "domain_factory function") {
                        Ok(f) => quote! { #f(#(#sub_args),*) },
                        Err(err) => err,
                    }
                }
                DomainFactoryKind::AssociatedFunction { type_path, fn_name } => {
                    let fident = make_ident(fn_name);
                    if factory.has_self_receiver {
                        let inst_fn = instance_helper_ident(
                            factory.owner_type_path.as_deref().unwrap_or(type_path),
                        );
                        quote! { self.#inst_fn().#fident(#(#sub_args),*) }
                    } else {
                        match parse_path_or_compile_error(type_path, "domain_factory owner type") {
                            Ok(tpath) => quote! { #tpath::#fident(#(#sub_args),*) },
                            Err(err) => err,
                        }
                    }
                }
            }
        }
        BoundLeaf::RepeatingGroup {
            group_name,
            since_version,
            ..
        } => {
            if let Some(grp_var) = grp_vars.get(group_name) {
                quote! { #grp_var }
            } else {
                let g_snake = to_snake_case(group_name);
                let fn_ident = format_ident!("map_{}_{}", msg_snake, g_snake);
                if *since_version > 0 {
                    let absent_fn = format_ident!("absent_{}_{}", msg_snake, g_snake);
                    let sv = version_cmp_lit(*since_version, hdr_ver_is_u16);
                    quote! { if header.version >= #sv { self.#fn_ident(msg_slice, &mut cursor) } else { self.#absent_fn() } }
                } else {
                    quote! { self.#fn_ident(msg_slice, &mut cursor) }
                }
            }
        }
        BoundLeaf::Unmapped { param_name, .. } => {
            let fn_name = next_unmapped_fn_name(
                "supply",
                msg_snake,
                param_name,
                unmapped_totals,
                unmapped_occ,
            );
            let fn_ident = format_ident!("{fn_name}");
            quote! { self.#fn_ident(msg_slice, #hdr_len_expr) }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_decode_primitive(
    since_version: u16,
    hdr_ver_is_u16: bool,
    _hdr_len_expr: &TokenStream,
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
    let read_expr =
        emit_read_prim_expr(def.primitive, byte_order, quote!(msg_slice), abs_off.clone());
    let bound_check = if prevent_overruns {
        check_cursor_bounds(abs_off.clone(), quote!(#size))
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
    } else if def.primitive == PrimitiveKind::Float {
        quote!(::core::primitive::f32::NAN)
    } else if def.primitive == PrimitiveKind::Double {
        quote!(::core::primitive::f64::NAN)
    } else {
        quote!(0)
    };
    let sv = version_cmp_lit(since_version, hdr_ver_is_u16);
    let live_body = if prevent_overruns {
        quote! {{
            match (#abs_off).checked_add(#size) {
                ::core::option::Option::Some(__end) if __end <= __block_end => {}
                _ => return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun),
            }
            #bound_check
            let __v: #prim_ty = #read_expr;
            #range_check
            __v
        }}
    } else {
        quote! {{
            match (#abs_off).checked_add(#size) {
                ::core::option::Option::Some(__end)
                    if __end <= __block_end && __end <= msg_slice.len() =>
                {
                    let __v: #prim_ty = #read_expr;
                    #range_check
                    __v
                }
                _ => #absent_val,
            }
        }}
    };
    if since_version == 0 {
        live_body
    } else {
        quote! {{
            if header.version < #sv {
                #absent_val
            } else {
                #live_body
            }
        }}
    }
}

fn emit_decode_fixed_bytes(
    since_version: u16,
    hdr_ver_is_u16: bool,
    _hdr_len_expr: &TokenStream,
    total_len: usize,
    abs_off: TokenStream,
    prevent_overruns: bool,
    _byte_order: ByteOrder,
) -> TokenStream {
    let check = if prevent_overruns {
        check_cursor_bounds(abs_off.clone(), quote!(#total_len))
    } else {
        quote!()
    };
    let sv = version_cmp_lit(since_version, hdr_ver_is_u16);
    let live_body = if prevent_overruns {
        quote! {{
            match (#abs_off).checked_add(#total_len) {
                ::core::option::Option::Some(__end) if __end <= __block_end => {}
                _ => return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::BufferOverrun),
            }
            #check
            &msg_slice[#abs_off..#abs_off + #total_len]
        }}
    } else {
        quote! {{
            match (#abs_off).checked_add(#total_len) {
                ::core::option::Option::Some(__end)
                    if __end <= __block_end && __end <= msg_slice.len() =>
                {
                    &msg_slice[#abs_off..#abs_off + #total_len]
                }
                _ => &[] as &[u8],
            }
        }}
    };
    if since_version == 0 {
        live_body
    } else {
        quote! {{
            if header.version < #sv {
                &[] as &[u8]
            } else {
                #live_body
            }
        }}
    }
}

pub fn emit_proxy_trait(
    plan: &ProxyPlan,
    discovered: &DiscoveredElements,
) -> TokenStream {
    let trait_ident = make_ident(&plan.config.trait_name);
    let check_ranges = plan.config.check_field_values_are_in_range;
    let prevent_overruns = plan.config.prevent_buffer_overruns;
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
            default_methods.push(quote! {
                fn abort(&mut self) {}
            });
        }
    }

    let mut instance_owners = BTreeSet::new();
    for mapped in &plan.messages {
        collect_instance_owners(&mapped.bindings, &mut instance_owners);
    }
    for owner_path in &instance_owners {
        let inst_fn = instance_helper_ident(owner_path);
        match parse_type_or_compile_error(owner_path, "owner") {
            Ok(owner_ty) => required_methods.push(quote! {
                fn #inst_fn(&self) -> &#owner_ty;
            }),
            Err(err) => required_methods.push(quote!(#err;)),
        }
    }

    for mapped in &plan.messages {
        let msg = &mapped.schema;
        let msg_snake = to_snake_case(&mapped.method.method_name);
        let method_ident = make_ident(&mapped.method.method_name);

        let mut unmapped_totals = BTreeMap::new();
        count_unmapped_names(&mapped.bindings, &mut unmapped_totals);
        let mut unmapped_occ_req = BTreeMap::new();
        collect_proxy_required_methods(
            &msg_snake,
            &mapped.bindings,
            &unmapped_totals,
            &mut unmapped_occ_req,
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

        let hdr_layout = &msg.header_layout;
        let header_len = hdr_layout.byte_len;
        let hdr_standard = is_standard_header(hdr_layout);
        let block_len = msg.block_length as u16;
        let template_id = msg.id;
        let schema_id = msg.schema_id;
        let version = msg.version;

        let mut var_len_exprs = Vec::new();
        let mut prepare_stmts = Vec::new();
        let mut encode_stmts = Vec::new();
        let mut bound_groups: BTreeMap<String, (syn::Ident, syn::Ident)> = BTreeMap::new();

        let has_bound_groups = has_any_bound_group(&mapped.bindings);
        let has_unmapped = !unmapped_totals.is_empty();
        let proxy_target = if matches!(plan.config.offer_strategy, OfferStrategy::TryClaim) {
            quote!(__guard.proxy)
        } else {
            quote!(self)
        };

        let mut unmapped_occ_call = BTreeMap::new();
        let mut next_tmp = 0usize;
        for bp in &mapped.bindings {
            emit_proxy_param_prepare(
                &msg_snake,
                header_len,
                &proxy_target,
                bp,
                quote!(),
                bp.param_ty_str.trim_start().starts_with('&'),
                discovered,
                check_ranges,
                &unmapped_totals,
                &mut unmapped_occ_call,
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
                    #proxy_target.#fn_ident(__dst, &mut __var_cursor, #val_ident);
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
            prepare_stmts.push(quote! {
                assert!(#slice_ident.len() <= #max_vd_len, "SBE var-data exceeds length prefix max");
            });
            var_len_exprs.push(quote!(#len_sz + #slice_ident.len()));
            var_write_stmts.push(quote! {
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

        let hdr_write_stmts = if hdr_standard {
            let hdr_encode = match msg.byte_order {
                ByteOrder::BigEndian => quote!(__hdr.encode_be()),
                ByteOrder::LittleEndian => quote!(__hdr.encode_le()),
            };
            quote! {
                let __hdr = ::sbe_domain_mapper::SbeMessageHeader {
                    block_length: #block_len,
                    template_id: #template_id,
                    schema_id: #schema_id,
                    version: #version,
                };
                let __hdr_bytes = #hdr_encode;
                __dst[0..8].copy_from_slice(&__hdr_bytes);
            }
        } else {
            let bo = hdr_layout.byte_order;
            let hdr_writes: Vec<TokenStream> = [
                (&hdr_layout.block_length, quote!(#block_len)),
                (&hdr_layout.template_id, quote!(#template_id)),
                (&hdr_layout.schema_id, quote!(#schema_id)),
                (&hdr_layout.version, quote!(#version)),
            ]
            .into_iter()
            .map(|(field, val)| {
                let off = field.offset;
                emit_write_prim_expr(field.kind, bo, quote!(__dst), quote!(#off), val)
            })
            .collect();
            quote! {
                __dst[0..#header_len].fill(0);
                #(#hdr_writes)*
            }
        };

        let dropped_null_stmts = emit_init_dropped_fixed_fields(msg, &mapped.bindings, header_len);

        let var_cursor_done = if has_var_cursor {
            quote! { let _ = __var_cursor; }
        } else {
            quote!()
        };

        let encode_body_no_zero = quote! {
            #hdr_write_stmts
            #(#dropped_null_stmts)*
            #var_cursor_init
            #(#encode_stmts)*
            #(#group_write_stmts)*
            #(#var_write_stmts)*
            #var_cursor_done
        };
        let encode_body_with_zero = quote! {
            __dst[#header_len..#fixed_total].fill(0);
            #encode_body_no_zero
        };

        let scratch_alloc = if msg.data_fields.is_empty()
            && msg.groups.is_empty()
            && fixed_total <= 4096
        {
            quote! {
                let mut __buf = [0u8; #fixed_total];
                let __dst: &mut [u8] = &mut __buf;
            }
        } else {
            quote! {
                let mut __stack = [0u8; 4096];
                let mut __heap;
                let __dst: &mut [u8] = if __total_len <= 4096 {
                    &mut __stack[..__total_len]
                } else {
                    __heap = ::std::vec![0u8; __total_len];
                    &mut __heap[..]
                };
            }
        };

        let method_body = match plan.config.offer_strategy {
            OfferStrategy::Offer => {
                quote! {
                    #(#default_vd_inits)*
                    #(#prepare_stmts)*
                    let __total_len = #total_len_expr;
                    #scratch_alloc
                    #encode_body_no_zero
                    self.offer(__dst, 0, __total_len)
                }
            }
            OfferStrategy::TryClaim => {
                let overrun_check = if prevent_overruns {
                    quote! {
                        let __claim_buf_len = __guard.proxy.claimed_buffer().len();
                        let __claim_end = __off
                            .checked_add(__total_len)
                            .expect("SBE claimed buffer offset overflow");
                        assert!(
                            __claim_end <= __claim_buf_len,
                            "SBE claimed buffer too small: need {}, have {}",
                            __claim_end,
                            __claim_buf_len
                        );
                    }
                } else {
                    quote!()
                };
                let write_phase = if has_bound_groups || has_unmapped {
                    quote! {
                        #scratch_alloc
                        #encode_body_no_zero
                        __guard.proxy.claimed_buffer()[__off..__off + __total_len].copy_from_slice(__dst);
                    }
                } else {
                    quote! {
                        let __dst: &mut [u8] = &mut __guard.proxy.claimed_buffer()[__off..__off + __total_len];
                        #encode_body_with_zero
                    }
                };
                quote! {
                    #(#default_vd_inits)*
                    #(#prepare_stmts)*
                    let __total_len = #total_len_expr;
                    let __claim_res = self.try_claim(__total_len);
                    if !self.is_try_claim_successful(__claim_res) {
                        return __claim_res;
                    }
                    struct __SbeClaimGuard<'g, P: ?Sized + #trait_ident> {
                        proxy: &'g mut P,
                        armed: bool,
                    }
                    impl<'g, P: ?Sized + #trait_ident> ::core::ops::Drop for __SbeClaimGuard<'g, P> {
                        fn drop(&mut self) {
                            if self.armed {
                                self.proxy.abort();
                            }
                        }
                    }
                    let mut __guard = __SbeClaimGuard {
                        proxy: self,
                        armed: true,
                    };
                    let __off = __guard.proxy.claimed_offset();
                    #overrun_check
                    #write_phase
                    __guard.armed = false;
                    __guard.proxy.commit();
                    __claim_res
                }
            }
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

fn has_any_bound_group(bindings: &[BoundParam]) -> bool {
    bindings.iter().any(|b| match &b.binding {
        BoundLeaf::RepeatingGroup { .. } => true,
        BoundLeaf::CompositeFactory { bindings, .. }
        | BoundLeaf::SelfMessageFactory { bindings, .. } => has_any_bound_group(bindings),
        _ => false,
    })
}

fn collect_covered_fixed_intervals(bindings: &[BoundParam], out: &mut Vec<(usize, usize)>) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::PrimitiveBlock { offset, def, .. } => {
                if def.presence != Presence::Constant {
                    out.push((*offset, *offset + def.byte_len()));
                }
            }
            BoundLeaf::FixedArray { offset, def, .. } => {
                if def.presence != Presence::Constant {
                    out.push((*offset, *offset + def.byte_len()));
                }
            }
            BoundLeaf::BitChoice {
                offset, encoding, ..
            } => {
                out.push((*offset, *offset + encoding.byte_len()));
            }
            BoundLeaf::EnumField {
                offset,
                const_enum_value: None,
                enum_def,
                ..
            } => {
                out.push((*offset, *offset + enum_def.encoding.byte_len()));
            }
            BoundLeaf::CompositeFactory { bindings, .. }
            | BoundLeaf::SelfMessageFactory { bindings, .. } => {
                collect_covered_fixed_intervals(bindings, out);
            }
            _ => {}
        }
    }
}

fn collect_dropped_null_writes(
    fields: &[MessageField],
    base_offset: usize,
    header_len: usize,
    byte_order: ByteOrder,
    covered: &[(usize, usize)],
    out: &mut Vec<TokenStream>,
) -> Result<(), String> {
    let overlaps = |s: usize, e: usize| covered.iter().any(|&(cs, ce)| cs < e && s < ce);
    let mut visited: BTreeSet<(usize, usize, bool)> = BTreeSet::new();
    let mut budget = 65_536usize;
    for f in fields {
        if f.presence == Presence::Constant || f.const_enum_value.is_some() {
            continue;
        }
        collect_dropped_type_nulls(
            &f.ty,
            base_offset + f.offset,
            f.presence,
            header_len,
            byte_order,
            &overlaps,
            &mut visited,
            &mut budget,
            out,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_dropped_type_nulls(
    ty: &TypeRef,
    abs_rel_offset: usize,
    field_presence: Presence,
    header_len: usize,
    byte_order: ByteOrder,
    overlaps: &impl Fn(usize, usize) -> bool,
    visited: &mut BTreeSet<(usize, usize, bool)>,
    budget: &mut usize,
    out: &mut Vec<TokenStream>,
) -> Result<(), String> {
    if *budget == 0 {
        return Err(
            "SBE schema exceeds maximum dropped-field null initialization budget (65536)"
                .to_string(),
        );
    }
    *budget -= 1;
    match ty {
        TypeRef::Composite(comp) => {
            let key = (
                Arc::as_ptr(comp) as usize,
                abs_rel_offset,
                field_presence == Presence::Constant,
            );
            if !visited.insert(key) {
                return Ok(());
            }
            for cf in &comp.fields {
                if cf.presence == Presence::Constant || cf.const_enum_value.is_some() {
                    continue;
                }
                collect_dropped_type_nulls(
                    &cf.kind,
                    abs_rel_offset + cf.offset,
                    cf.presence,
                    header_len,
                    byte_order,
                    overlaps,
                    visited,
                    budget,
                    out,
                )?;
            }
        }
        TypeRef::Primitive(p) => {
            if p.presence == Presence::Constant || field_presence == Presence::Constant {
                return Ok(());
            }
            if let Some(null_expr) = emit_null_value_expr(p, p.primitive) {
                let esz = p.primitive.byte_len();
                let mut i = 0usize;
                while i < p.length {
                    let s = abs_rel_offset + i * esz;
                    let e = s + esz;
                    if overlaps(s, e) {
                        i += 1;
                        continue;
                    }
                    let run_start_idx = i;
                    let mut run_end_idx = i + 1;
                    while run_end_idx < p.length {
                        let ns = abs_rel_offset + run_end_idx * esz;
                        let ne = ns + esz;
                        if overlaps(ns, ne) {
                            break;
                        }
                        run_end_idx += 1;
                    }
                    let count = run_end_idx - run_start_idx;
                    let wire_start = header_len + abs_rel_offset + run_start_idx * esz;
                    if count == 1 {
                        out.push(emit_write_prim_expr(
                            p.primitive,
                            byte_order,
                            quote!(__dst),
                            quote!(#wire_start),
                            null_expr.clone(),
                        ));
                    } else if esz == 1 {
                        let wire_end = wire_start + count;
                        let byte_val: u8 = match p.effective_null() {
                            Some(nv) => nv as u8,
                            None => 0,
                        };
                        out.push(quote! { __dst[#wire_start..#wire_end].fill(#byte_val); });
                    } else {
                        let write_one = emit_write_prim_expr(
                            p.primitive,
                            byte_order,
                            quote!(__dst),
                            quote!((#wire_start + __k * #esz)),
                            null_expr.clone(),
                        );
                        out.push(quote! {
                            for __k in 0..#count {
                                #write_one
                            }
                        });
                    }
                    i = run_end_idx;
                }
            }
        }
        TypeRef::Enum(edef) => {
            let s = abs_rel_offset;
            let e = s + edef.encoding.byte_len();
            if !overlaps(s, e) {
                if let Some(nv) = edef.null_value {
                    if nv != 0 {
                        let lit = int_lit(nv, edef.encoding);
                        let wire_off = header_len + s;
                        out.push(emit_write_prim_expr(
                            edef.encoding,
                            byte_order,
                            quote!(__dst),
                            quote!(#wire_off),
                            quote!(#lit),
                        ));
                    }
                }
            }
        }
        TypeRef::Set(_) => {}
    }
    Ok(())
}

fn emit_init_dropped_fixed_fields(
    msg: &MessageSchema,
    bindings: &[BoundParam],
    header_len: usize,
) -> Vec<TokenStream> {
    let mut covered = Vec::new();
    collect_covered_fixed_intervals(bindings, &mut covered);
    let mut out = Vec::new();
    if let Err(msg) =
        collect_dropped_null_writes(&msg.fields, 0, header_len, msg.byte_order, &covered, &mut out)
    {
        return vec![quote!(::core::compile_error!(#msg);)];
    }
    out
}

fn collect_proxy_required_methods(
    msg_snake: &str,
    bindings: &[BoundParam],
    unmapped_totals: &BTreeMap<String, usize>,
    unmapped_occ: &mut BTreeMap<String, usize>,
    emitted_aux: &mut BTreeSet<String>,
    required_methods: &mut Vec<TokenStream>,
) {
    for bp in bindings {
        match &bp.binding {
            BoundLeaf::RepeatingGroup { group_name, .. } => {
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
                let fn_name = next_unmapped_fn_name(
                    "encode_unmapped",
                    msg_snake,
                    param_name,
                    unmapped_totals,
                    unmapped_occ,
                );
                if emitted_aux.insert(fn_name.clone()) {
                    let fn_ident = format_ident!("{fn_name}");
                    required_methods.push(quote! {
                        fn #fn_ident(&mut self, dst: &mut [u8], block_offset: usize, param: #target_ty);
                    });
                }
            }
            BoundLeaf::CompositeFactory { bindings: sub, .. }
            | BoundLeaf::SelfMessageFactory { bindings: sub, .. } => {
                collect_proxy_required_methods(
                    msg_snake,
                    sub,
                    unmapped_totals,
                    unmapped_occ,
                    emitted_aux,
                    required_methods,
                );
            }
            _ => {}
        }
    }
}

fn emit_proxy_slice_prepare(
    slice_var: &syn::Ident,
    val_expr: &TokenStream,
    (expr_is_ref, as_text): (bool, bool),
    (view_factory, converter): (&Option<DataViewFactorySpec>, &Option<ConverterCall>),
    conv_prefix: &str,
    next_tmp: &mut usize,
    prepare_stmts: &mut Vec<TokenStream>,
) {
    if let Some(vf) = view_factory {
        let borrow = if vf.borrows_buffer {
            quote!(::sbe_domain_mapper::DataViewRef::as_slice(&#val_expr))
        } else {
            quote!(::sbe_domain_mapper::DataView::as_slice(&#val_expr))
        };
        prepare_stmts.push(quote! { let #slice_var: &[u8] = #borrow; });
    } else if let Some(conv) = converter {
        let tid = *next_tmp;
        *next_tmp += 1;
        let owned_var = format_ident!("{conv_prefix}_{tid}");
        let arg = emit_conv_arg_adapter(val_expr.clone(), expr_is_ref, conv);
        let call = emit_conv_call(conv, arg, false);
        prepare_stmts.push(quote! { let #owned_var = #call; });
        if as_text {
            prepare_stmts.push(quote! { let #slice_var: &[u8] = #owned_var.as_bytes(); });
        } else {
            prepare_stmts.push(quote! { let #slice_var: &[u8] = &#owned_var[..]; });
        }
    } else if as_text {
        prepare_stmts.push(quote! { let #slice_var: &[u8] = #val_expr.as_bytes(); });
    } else {
        prepare_stmts.push(quote! { let #slice_var: &[u8] = &#val_expr[..]; });
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_proxy_param_prepare(
    msg_snake: &str,
    header_len: usize,
    proxy_target: &TokenStream,
    bp: &BoundParam,
    parent_access: TokenStream,
    expr_is_ref: bool,
    discovered: &DiscoveredElements,
    check_ranges: bool,
    unmapped_totals: &BTreeMap<String, usize>,
    unmapped_occ: &mut BTreeMap<String, usize>,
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
            converter,
            is_bitset,
            ..
        } => {
            if def.presence == Presence::Constant {
                return;
            }
            let tid = *next_tmp;
            *next_tmp += 1;
            let prim_var = format_ident!("__prim_val_{tid}");
            let raw_expr = if let Some(conv) = converter {
                let arg = emit_conv_arg_adapter(val_expr, expr_is_ref, conv);
                emit_conv_call(conv, arg, true)
            } else if expr_is_ref {
                quote!(*(#val_expr))
            } else {
                val_expr
            };
            let range_check = if check_ranges && !*is_bitset {
                emit_int_range_guard(def, true)
            } else {
                quote!()
            };
            let prim_ty: Type = syn::parse_str(def.primitive.rust_ident()).unwrap();
            prepare_stmts.push(quote! {
                let #prim_var: #prim_ty = {
                    let __v: #prim_ty = #raw_expr;
                    #range_check
                    __v
                };
            });
            let abs_off = quote!(#header_len + #offset);
            let write_stmt = emit_write_prim_expr(
                def.primitive,
                *byte_order,
                quote!(__dst),
                abs_off,
                quote!(#prim_var),
            );
            encode_stmts.push(write_stmt);
        }
        BoundLeaf::FixedArray {
            offset,
            def,
            byte_order,
            repr,
            const_bytes,
            view_factory,
            converter,
            as_string,
            ..
        } => {
            if const_bytes.is_some() || def.presence == Presence::Constant {
                return;
            }
            let abs_off = quote!(#header_len + #offset);
            match repr {
                FixedArrayRepr::PrimArray(kind, _)
                | FixedArrayRepr::PrimArrayRef(kind, _)
                | FixedArrayRepr::PrimVec(kind)
                | FixedArrayRepr::PrimSlice(kind) => {
                    let tid = *next_tmp;
                    *next_tmp += 1;
                    let elems_var = format_ident!("__arr_elems_{tid}");
                    let elem_ty: Type = syn::parse_str(kind.rust_ident()).unwrap();
                    let elem_sz = kind.byte_len();
                    let count = def.length;
                    let elem_range = if check_ranges && kind.is_integer() {
                        let g = emit_int_range_guard(def, true);
                        quote! {
                            for &__v in #elems_var.iter() {
                                #g
                            }
                        }
                    } else {
                        quote!()
                    };
                    prepare_stmts.push(quote! {
                        let #elems_var: &[#elem_ty] = &#val_expr[..];
                        assert!(
                            #elems_var.len() <= #count,
                            "SBE fixed array length {} exceeds schema length {}",
                            #elems_var.len(),
                            #count
                        );
                        #elem_range
                    });
                    let w_elem = emit_write_prim_expr(
                        *kind,
                        *byte_order,
                        quote!(__dst),
                        quote!(#abs_off + __i * #elem_sz),
                        quote!(__elem),
                    );
                    let tail_fill = emit_null_value_expr(def, *kind).map_or_else(
                        || quote!(),
                        |null_expr| {
                            let w_null = emit_write_prim_expr(
                                *kind,
                                *byte_order,
                                quote!(__dst),
                                quote!(#abs_off + __i * #elem_sz),
                                null_expr,
                            );
                            quote! {
                                for __i in #elems_var.len()..#count {
                                    #w_null
                                }
                            }
                        },
                    );
                    encode_stmts.push(quote! {
                        for (__i, &__elem) in #elems_var.iter().enumerate() {
                            #w_elem
                        }
                        #tail_fill
                    });
                    return;
                }
                _ => {}
            }

            let tid = *next_tmp;
            *next_tmp += 1;
            let slice_var = format_ident!("__arr_bytes_{tid}");
            let max_len = def.byte_len();
            emit_proxy_slice_prepare(
                &slice_var,
                &val_expr,
                (expr_is_ref, *as_string),
                (view_factory, converter),
                "__arr_conv",
                next_tmp,
                prepare_stmts,
            );
            prepare_stmts.push(quote! {
                assert!(
                    #slice_var.len() <= #max_len,
                    "SBE fixed array length {} exceeds schema length {}",
                    #slice_var.len(),
                    #max_len
                );
            });
            if check_ranges && *as_string {
                prepare_stmts.push(quote! {
                    assert!(!#slice_var.contains(&0u8), "SBE fixed string contains NUL byte");
                });
                if def.is_ascii_char_text() {
                    prepare_stmts.push(quote! {
                        assert!(#slice_var.is_ascii(), "SBE ASCII fixed string contains non-ASCII bytes");
                    });
                }
            }
            encode_stmts.push(quote! {
                __dst[#abs_off..#abs_off + #slice_var.len()].copy_from_slice(#slice_var);
            });
        }
        BoundLeaf::BitChoice {
            offset,
            encoding,
            byte_order,
            bit_index,
            ..
        } => {
            let tid = *next_tmp;
            *next_tmp += 1;
            let bit_var = format_ident!("__bit_flag_{tid}");
            let b_expr = if expr_is_ref {
                quote!(*(#val_expr))
            } else {
                val_expr
            };
            prepare_stmts.push(quote! { let #bit_var: bool = #b_expr; });
            let abs_off = quote!(#header_len + #offset);
            let read_cur =
                emit_read_prim_expr(*encoding, *byte_order, quote!(__dst), abs_off.clone());
            let write_cur = emit_write_prim_expr(
                *encoding,
                *byte_order,
                quote!(__dst),
                abs_off,
                quote!(__updated),
            );
            encode_stmts.push(quote! {
                if #bit_var {
                    let __cur = (#read_cur) as u64;
                    let __updated = __cur | (1u64 << #bit_index);
                    #write_cur
                }
            });
        }
        BoundLeaf::EnumField {
            offset,
            const_enum_value,
            enum_def,
            enum_spec,
            byte_order,
            enum_ty,
            ..
        } => {
            if const_enum_value.is_some() {
                return;
            }
            let tid = *next_tmp;
            *next_tmp += 1;
            let ev_var = format_ident!("__enum_val_{tid}");
            let prim_ty: Type = syn::parse_str(enum_def.encoding.rust_ident()).unwrap();
            let arms: Vec<TokenStream> = enum_spec
                .variants
                .iter()
                .map(|(vname, explicit, has_fields)| {
                    let v_ident = make_ident(vname);
                    if *has_fields {
                        return quote! { #enum_ty::#v_ident(__raw) => __raw, };
                    }
                    if explicit.is_none() && vname.eq_ignore_ascii_case("NullVal") {
                        let nv = enum_def.null_value.unwrap_or(0);
                        let lit = int_lit(nv, enum_def.encoding);
                        return quote! { #enum_ty::#v_ident => #lit, };
                    }
                    let target_case = explicit.as_deref().unwrap_or(vname.as_str());
                    let cdef = enum_def
                        .cases
                        .iter()
                        .find(|c| normalize_ident(&c.name) == normalize_ident(target_case))
                        .unwrap();
                    let lit = int_lit(cdef.value, enum_def.encoding);
                    quote! { #enum_ty::#v_ident => #lit, }
                })
                .collect();
            prepare_stmts.push(quote! {
                let #ev_var: #prim_ty = match #val_expr {
                    #(#arms)*
                };
            });
            let abs_off = quote!(#header_len + #offset);
            let write_stmt = emit_write_prim_expr(
                enum_def.encoding,
                *byte_order,
                quote!(__dst),
                abs_off,
                quote!(#ev_var),
            );
            encode_stmts.push(write_stmt);
        }
        BoundLeaf::VarData {
            data_index,
            field,
            view_factory,
            converter,
            ..
        } => {
            let slice_ident = format_ident!("__proxy_vd_{data_index}");
            emit_proxy_slice_prepare(
                &slice_ident,
                &val_expr,
                (expr_is_ref, field.is_text()),
                (view_factory, converter),
                "__vd_conv",
                next_tmp,
                prepare_stmts,
            );
            if check_ranges && field.is_text() && is_ascii_encoding(field.character_encoding.as_deref()) {
                prepare_stmts.push(quote! {
                    assert!(#slice_ident.is_ascii(), "SBE ASCII var-data contains non-ASCII bytes");
                });
            }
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
            let accessors = factory
                .output_ty_path
                .as_deref()
                .and_then(|p| discovered.domain_accessors.get(p))
                .or_else(|| discovered.domain_accessors.get(domain_name))
                .map(|v| v.as_slice())
                .unwrap_or_else(|| factory.accessors.as_slice());

            for sub_bp in bindings {
                let sub_target_norm = normalize_ident(sub_bp.param_name.as_str());
                let access_expr = if let Some(explicit_method) = &sub_bp.accessor_method {
                    let m = make_ident(explicit_method);
                    Some((
                        quote!(#root_var.#m()),
                        sub_bp.param_ty_str.trim_start().starts_with('&'),
                    ))
                } else {
                    accessors
                        .iter()
                        .find(|acc| {
                            acc.sbe_path
                                .as_deref()
                                .is_some_and(|sp| normalize_ident(sp) == sub_target_norm)
                        })
                        .or_else(|| {
                            accessors.iter().find(|acc| {
                                let stripped = strip_get_prefix(&acc.method_name);
                                normalize_ident(&acc.method_name) == sub_target_norm
                                    || normalize_ident(stripped) == sub_target_norm
                            })
                        })
                        .map(|acc| {
                            let m = make_ident(&acc.method_name);
                            (
                                quote!(#root_var.#m()),
                                acc.return_ty_str.trim_start().starts_with('&'),
                            )
                        })
                };
                let (final_access, child_is_ref) = access_expr.unwrap_or_else(|| {
                    let f = make_ident(&sub_bp.param_name);
                    let need_as_deref = matches!(
                        sub_bp.binding,
                        BoundLeaf::VarData { .. } | BoundLeaf::FixedArray { .. }
                    );
                    if need_as_deref && !sub_bp.param_ty_str.trim_start().starts_with('&') {
                        (quote!(&#root_var.#f), true)
                    } else {
                        // Field access on `let ref root = ...` of an owned field produces value for Copy types unless prefixed with `&`
                        let field_is_ref = sub_bp.param_ty_str.trim_start().starts_with('&');
                        (quote!(#root_var.#f), field_is_ref)
                    }
                });
                emit_proxy_param_prepare(
                    msg_snake,
                    header_len,
                    proxy_target,
                    sub_bp,
                    final_access,
                    child_is_ref,
                    discovered,
                    check_ranges,
                    unmapped_totals,
                    unmapped_occ,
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
            let fn_name = next_unmapped_fn_name(
                "encode_unmapped",
                msg_snake,
                param_name,
                unmapped_totals,
                unmapped_occ,
            );
            let fn_ident = format_ident!("{fn_name}");
            encode_stmts.push(quote! {
                #proxy_target.#fn_ident(__dst, #header_len, #val_expr);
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
    let (type_min, type_max): (i128, i128) = match def.primitive {
        PrimitiveKind::Char | PrimitiveKind::Uint8 => (0, u8::MAX as i128),
        PrimitiveKind::Int8 => (i8::MIN as i128, i8::MAX as i128),
        PrimitiveKind::Int16 => (i16::MIN as i128, i16::MAX as i128),
        PrimitiveKind::Uint16 => (0, u16::MAX as i128),
        PrimitiveKind::Int32 => (i32::MIN as i128, i32::MAX as i128),
        PrimitiveKind::Uint32 => (0, u32::MAX as i128),
        PrimitiveKind::Int64 => (i64::MIN as i128, i64::MAX as i128),
        PrimitiveKind::Uint64 => (0, u64::MAX as i128),
        PrimitiveKind::Float | PrimitiveKind::Double => return quote!(),
    };
    let min_chk = def.effective_min().and_then(|mv| {
        if mv <= type_min {
            return None;
        }
        let mlit = int_lit(mv, def.primitive);
        if is_proxy {
            Some(quote! { assert!(__v >= #mlit, "SBE field out of min range"); })
        } else {
            Some(quote! { if __v < #mlit { return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::OutOfRange); } })
        }
    });
    let max_chk = def.effective_max().and_then(|mv| {
        if mv >= type_max {
            return None;
        }
        let mlit = int_lit(mv, def.primitive);
        if is_proxy {
            Some(quote! { assert!(__v <= #mlit, "SBE field out of max range"); })
        } else {
            Some(quote! { if __v > #mlit { return ::core::result::Result::Err(::sbe_domain_mapper::SbeError::OutOfRange); } })
        }
    });
    if min_chk.is_none() && max_chk.is_none() {
        return quote!();
    }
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
                type_path: String::new(),
                variants: vec![("OrderNew".into(), None, false)],
                variant_payload_tys: BTreeMap::new(),
                invalid_variants: Vec::new(),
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

    #[test]
    fn codegen_emits_custom_header_constants_arrays_nulls_tryclaim_abort_and_version_groups() {
        let xml = r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="w5" id="42" version="3" headerType="customHdr" byteOrder="bigEndian">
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
              <type name="length" primitiveType="uint16"/>
              <type name="varData" primitiveType="uint8" length="0" characterEncoding="US-ASCII"/>
            </composite>
            <type name="Tag4" primitiveType="char" length="4" presence="constant">ABCD</type>
            <type name="Prices3" primitiveType="uint16" length="3" minValue="10" maxValue="999"/>
            <type name="OptVal" primitiveType="int32" presence="optional"/>
            <enum name="Side" encodingType="uint8" nullValue="255">
              <validValue name="BUY">1</validValue>
            </enum>
          </types>
          <sbe:message name="Trade" id="100">
            <field name="tag" id="1" type="Tag4"/>
            <field name="side" id="2" type="Side" presence="constant" valueRef="Side.BUY"/>
            <field name="prices" id="3" type="Prices3"/>
            <field name="droppedOpt" id="4" type="OptVal"/>
            <field name="droppedSide" id="5" type="Side"/>
            <field name="flt" id="6" type="float" presence="optional" sinceVersion="2"/>
            <group name="fills" id="7" sinceVersion="2">
              <field name="px" id="8" type="uint32"/>
            </group>
            <data name="text" id="9" type="varAscii"/>
          </sbe:message>
        </sbe:messageSchema>"#;
        let reg = test_reg(xml);
        let mut d = DiscoveredElements::default();
        d.enums.insert(
            "Side".into(),
            EnumMappingSpec {
                package: "dom".into(),
                enum_name: "Side".into(),
                type_path: "crate::dom::Side".into(),
                variants: vec![("Buy".into(), None, false)],
                variant_payload_tys: BTreeMap::new(),
                invalid_variants: Vec::new(),
            },
        );
        d.handlers.insert(
            "H".into(),
            HandlerOrTargetSpec {
                package: "dom".into(),
                type_name: "H".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "w5.Trade".into(),
                    method_name: "on_trade".into(),
                    params: vec![
                        ParamSpec { name: "tag".into(), ty_str: "&str".into(), ty: syn::parse_str("&str").unwrap(), sbe_path: None, is_self_path: false },
                        ParamSpec { name: "side".into(), ty_str: "crate::dom::Side".into(), ty: syn::parse_str("crate::dom::Side").unwrap(), sbe_path: None, is_self_path: false },
                        ParamSpec { name: "prices".into(), ty_str: "[u16;3]".into(), ty: syn::parse_str("[u16; 3]").unwrap(), sbe_path: None, is_self_path: false },
                        ParamSpec { name: "flt".into(), ty_str: "f32".into(), ty: syn::parse_str("f32").unwrap(), sbe_path: None, is_self_path: false },
                        ParamSpec { name: "fills".into(), ty_str: "Vec<u32>".into(), ty: syn::parse_str("Vec<u32>").unwrap(), sbe_path: None, is_self_path: false },
                        ParamSpec { name: "text".into(), ty_str: "&str".into(), ty: syn::parse_str("&str").unwrap(), sbe_path: None, is_self_path: false },
                    ],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );
        let a_plan = plan_adapter(
            AdapterConfig {
                trait_name: "TradeAdapter".into(),
                handler_classes: vec!["H".into()],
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
        syn::parse2::<syn::ItemTrait>(a_tokens.clone()).expect("custom adapter trait must parse");
        let a_code = a_tokens.to_string();
        assert!(a_code.contains("fn on_fragment < 'a > (& mut self , buffer : & 'a [u8]"), "explicit 'a lifetime missing");
        assert!(a_code.contains("__SbeCustomHeader"), "custom header struct missing");
        assert!(a_code.contains("fn absent_on_trade_fills"), "version-gated absent group method missing");
        assert!(a_code.contains("\"ABCD\""), "constant Tag4 literal missing");
        assert!(a_code.contains("read_u16_be"), "bigEndian multi-byte array decode missing");
        assert!(a_code.contains("is_ascii ()"), "US-ASCII runtime check missing");
        assert!(a_code.contains("f32 :: NAN"), "float NAN absent value missing");
        assert!(!a_code.contains("is_none_or") && !a_code.contains("map_or"), "must not emit is_none_or/map_or");

        let p_plan = plan_proxy(
            ProxyConfig {
                trait_name: "TradeTryClaimProxy".into(),
                target_classes: vec!["H".into()],
                offer_strategy: OfferStrategy::TryClaim,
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
        syn::parse2::<syn::ItemTrait>(p_tokens.clone()).expect("try_claim proxy trait must parse");
        let p_code = p_tokens.to_string();
        assert!(p_code.contains("fn abort (& mut self)"), "defaulted abort() missing");
        assert!(p_code.contains("__SbeClaimGuard"), "RAII abort guard missing");
        assert!(p_code.contains("claimed_buffer () . len ()"), "prevent_buffer_overruns check missing");
        assert!(p_code.contains("- 2147483648i32") && p_code.contains("255u8"), "dropped nullValue initialization missing");
        assert!(p_code.contains("write_u32_be"), "custom 10-byte BE header templateId write missing");
        assert!(p_code.contains("10usize +"), "custom 10-byte header offset missing");
        let check_pos = p_code.find("exceeds length prefix max").expect("pre-claim vd check missing");
        let claim_pos = p_code.find("self . try_claim (__total_len)").expect("try_claim call missing");
        assert!(check_pos < claim_pos, "validation checks must precede try_claim: {p_code}");
    }

    #[test]
    fn sbe_02_custom_uint64_block_length_emits_checked_addition_without_wrap() {
        let xml = r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="w5" id="1" headerType="WideHdr">
          <types>
            <composite name="WideHdr">
              <type name="blockLength" primitiveType="uint64" offset="0"/>
              <type name="templateId" primitiveType="uint16" offset="8"/>
              <type name="schemaId" primitiveType="uint16" offset="10"/>
              <type name="version" primitiveType="uint16" offset="12"/>
            </composite>
          </types>
          <sbe:message name="Ping" id="1">
            <field name="val" id="1" type="uint32"/>
          </sbe:message>
        </sbe:messageSchema>"#;
        let reg = test_reg(xml);
        let mut d = DiscoveredElements::default();
        d.handlers.insert(
            "H".into(),
            HandlerOrTargetSpec {
                package: "w5".into(),
                type_name: "H".into(),
                methods: vec![MessageMethodSpec {
                    message_fqn: "w5.Ping".into(),
                    method_name: "on_ping".into(),
                    params: vec![ParamSpec {
                        name: "val".into(),
                        ty_str: "u32".into(),
                        ty: syn::parse_str("u32").unwrap(),
                        sbe_path: None,
                        is_self_path: false,
                    }],
                    return_ty_str: None,
                    return_ty: None,
                }],
            },
        );
        let plan = plan_adapter(
            AdapterConfig {
                trait_name: "WideHdrAdapter".into(),
                handler_classes: vec!["H".into()],
                return_ty_str: None,
                return_ty: None,
                use_packages: vec!["w5".into()],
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
        syn::parse2::<syn::ItemTrait>(tokens.clone()).expect("wide adapter must parse");
        let code = tokens.to_string();
        assert!(code.contains("checked_add"), "must use checked_add on __block_end: {code}");
        assert!(code.contains("try_from"), "must use usize::try_from for uint64 blockLength: {code}");
    }
}
