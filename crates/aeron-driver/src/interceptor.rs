use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use aeron_common::concurrent::CountersManager;
use aeron_common::error::{AeronError, Result};
use aeron_common::interceptor::{
    ChannelInterceptor, IncomingDecision, IncomingIntoDecision, NotificationType, OutgoingDecision,
    OutgoingIntoDecision, TransportMetadata,
};

use crate::context::Context;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingChainOutcome<'a> {
    Deliver(Cow<'a, [u8]>),
    Drop { reply: Option<(SocketAddr, Vec<u8>)> },
}

/// Ordered outgoing & incoming channel interceptor chains loaded for a `MediaDriver`.
pub struct InterceptorChains {
    pub outgoing: Arc<[Arc<dyn ChannelInterceptor>]>,
    pub incoming: Arc<[Arc<dyn ChannelInterceptor>]>,
    all_unique: Vec<Arc<dyn ChannelInterceptor>>,
    pub has_ats: bool,
}

impl Default for InterceptorChains {
    fn default() -> Self {
        Self {
            outgoing: Arc::from(Vec::new()),
            incoming: Arc::from(Vec::new()),
            all_unique: Vec::new(),
            has_ats: false,
        }
    }
}

impl InterceptorChains {
    pub fn load(ctx: &Context, counters_manager: &mut CountersManager) -> Result<Arc<Self>> {
        let out_syms = parse_symbol_list(ctx.outgoing_interceptors());
        let in_syms = parse_symbol_list(ctx.incoming_interceptors());

        if out_syms.is_empty() && in_syms.is_empty() {
            return Ok(Arc::new(Self::default()));
        }

        let dyn_libs = parse_symbol_list(ctx.dynamic_libraries());
        let mut loaded_by_name: HashMap<String, Arc<dyn ChannelInterceptor>> = HashMap::new();

        let mut resolve_one = |sym: &str| -> Result<Arc<dyn ChannelInterceptor>> {
            if let Some(existing) = loaded_by_name.get(sym) {
                return Ok(Arc::clone(existing));
            }
            let instance = instantiate_interceptor_symbol(sym, &dyn_libs, ctx, counters_manager)?;
            loaded_by_name.insert(sym.to_string(), Arc::clone(&instance));
            Ok(instance)
        };

        let mut outgoing = Vec::with_capacity(out_syms.len());
        for sym in &out_syms {
            outgoing.push(resolve_one(sym)?);
        }

        let mut incoming = Vec::with_capacity(in_syms.len());
        for sym in &in_syms {
            incoming.push(resolve_one(sym)?);
        }

        let mut seen_ptrs = HashSet::new();
        let mut all_unique = Vec::new();
        for item in outgoing.iter().chain(incoming.iter()) {
            let ptr = Arc::as_ptr(item) as *const () as usize;
            if seen_ptrs.insert(ptr) {
                all_unique.push(Arc::clone(item));
            }
        }
        let has_ats = all_unique.iter().any(|i| i.is_ats());

        Ok(Arc::new(Self {
            outgoing: Arc::from(outgoing),
            incoming: Arc::from(incoming),
            all_unique,
            has_ats,
        }))
    }

    pub fn notify_transport(&self, transport: &TransportMetadata, event: NotificationType) {
        for i in &self.all_unique {
            i.on_transport_notification(transport, event);
        }
    }

    pub fn notify_publication(
        &self,
        transport: &TransportMetadata,
        session_id: i32,
        stream_id: i32,
        initial_term_id: i32,
        event: NotificationType,
    ) {
        for i in &self.all_unique {
            i.on_publication_notification(transport, session_id, stream_id, initial_term_id, event);
        }
    }

    pub fn notify_image(
        &self,
        transport: &TransportMetadata,
        session_id: i32,
        stream_id: i32,
        event: NotificationType,
    ) {
        for i in &self.all_unique {
            i.on_image_notification(transport, session_id, stream_id, event);
        }
    }

    pub fn close_all(&self) {
        for i in &self.all_unique {
            i.close();
        }
    }
}

#[inline]
pub fn run_outgoing_chain<'a>(
    chain: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    dest: SocketAddr,
    packet: &'a [u8],
    now_ns: i64,
) -> Result<Option<Cow<'a, [u8]>>> {
    if chain.is_empty() {
        return Ok(Some(Cow::Borrowed(packet)));
    }
    let mut current: Cow<'a, [u8]> = Cow::Borrowed(packet);
    for interceptor in chain {
        match interceptor.on_outgoing(transport, dest, &current, now_ns)? {
            OutgoingDecision::PassThrough => {}
            OutgoingDecision::Replace(next) => current = Cow::Owned(next),
            OutgoingDecision::Drop => return Ok(None),
        }
    }
    Ok(Some(current))
}

#[inline]
pub fn run_outgoing_chain_into<'a>(
    chain: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    dest: SocketAddr,
    packet: &'a [u8],
    now_ns: i64,
    scratch: &'a mut Vec<u8>,
) -> Result<Option<&'a [u8]>> {
    if chain.is_empty() {
        return Ok(Some(packet));
    }
    if chain.len() == 1 {
        return match chain[0].on_outgoing_into(transport, dest, packet, now_ns, scratch)? {
            OutgoingIntoDecision::PassThrough => Ok(Some(packet)),
            OutgoingIntoDecision::Replaced => Ok(Some(scratch.as_slice())),
            OutgoingIntoDecision::Drop => Ok(None),
        };
    }
    let mut use_scratch = false;
    let mut alt = Vec::new();
    for interceptor in chain {
        let decision = if use_scratch {
            std::mem::swap(&mut alt, scratch);
            interceptor.on_outgoing_into(transport, dest, alt.as_slice(), now_ns, scratch)?
        } else {
            interceptor.on_outgoing_into(transport, dest, packet, now_ns, scratch)?
        };
        match decision {
            OutgoingIntoDecision::PassThrough => {
                if use_scratch {
                    std::mem::swap(scratch, &mut alt);
                }
            }
            OutgoingIntoDecision::Replaced => use_scratch = true,
            OutgoingIntoDecision::Drop => return Ok(None),
        }
    }
    Ok(Some(if use_scratch {
        scratch.as_slice()
    } else {
        packet
    }))
}

#[inline]
pub fn run_incoming_chain<'a>(
    chain: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    src: SocketAddr,
    packet: &'a [u8],
    now_ns: i64,
) -> Result<IncomingChainOutcome<'a>> {
    if chain.is_empty() {
        return Ok(IncomingChainOutcome::Deliver(Cow::Borrowed(packet)));
    }
    let mut current: Cow<'a, [u8]> = Cow::Borrowed(packet);
    for interceptor in chain {
        match interceptor.on_incoming(transport, src, &current, now_ns)? {
            IncomingDecision::PassThrough => {}
            IncomingDecision::Replace(next) => current = Cow::Owned(next),
            IncomingDecision::Drop { reply } => return Ok(IncomingChainOutcome::Drop { reply }),
        }
    }
    Ok(IncomingChainOutcome::Deliver(current))
}

#[derive(Debug, PartialEq, Eq)]
pub enum IncomingChainIntoOutcome<'a> {
    Deliver(&'a [u8]),
    Drop { reply: Option<(SocketAddr, Vec<u8>)> },
}

#[inline]
pub fn run_incoming_chain_into<'a>(
    chain: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    src: SocketAddr,
    packet: &'a [u8],
    now_ns: i64,
    scratch: &'a mut Vec<u8>,
) -> Result<IncomingChainIntoOutcome<'a>> {
    if chain.is_empty() {
        return Ok(IncomingChainIntoOutcome::Deliver(packet));
    }
    if chain.len() == 1 {
        return match chain[0].on_incoming_into(transport, src, packet, now_ns, scratch)? {
            IncomingIntoDecision::PassThrough => Ok(IncomingChainIntoOutcome::Deliver(packet)),
            IncomingIntoDecision::Replaced => {
                Ok(IncomingChainIntoOutcome::Deliver(scratch.as_slice()))
            }
            IncomingIntoDecision::Drop { reply } => Ok(IncomingChainIntoOutcome::Drop { reply }),
        };
    }
    let mut use_scratch = false;
    let mut alt = Vec::new();
    for interceptor in chain {
        let decision = if use_scratch {
            std::mem::swap(&mut alt, scratch);
            interceptor.on_incoming_into(transport, src, alt.as_slice(), now_ns, scratch)?
        } else {
            interceptor.on_incoming_into(transport, src, packet, now_ns, scratch)?
        };
        match decision {
            IncomingIntoDecision::PassThrough => {
                if use_scratch {
                    std::mem::swap(scratch, &mut alt);
                }
            }
            IncomingIntoDecision::Replaced => use_scratch = true,
            IncomingIntoDecision::Drop { reply } => return Ok(IncomingChainIntoOutcome::Drop { reply }),
        }
    }
    Ok(IncomingChainIntoOutcome::Deliver(if use_scratch {
        scratch.as_slice()
    } else {
        packet
    }))
}

fn parse_symbol_list(spec: &str) -> Vec<String> {
    spec.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn instantiate_interceptor_symbol(
    symbol: &str,
    #[cfg_attr(not(unix), allow(unused_variables))] dynamic_libraries: &[String],
    ctx: &Context,
    counters_manager: &mut CountersManager,
) -> Result<Arc<dyn ChannelInterceptor>> {
    if let Some((_, factory)) = ctx
        .custom_interceptor_factories()
        .iter()
        .rev()
        .find(|(name, _)| name == symbol)
    {
        return factory(ctx, counters_manager);
    }

    #[cfg(feature = "ats")]
    if symbol == aeron_common::ats::ATS_INTERCEPTOR_SYMBOL_NAME {
        let cfg = match ctx.ats_config() {
            Some(c) => c.clone(),
            None => aeron_ats::AtsConfig::from_env()?,
        };
        let interceptor = aeron_ats::AtsChannelInterceptor::load(cfg, counters_manager)?;
        return Ok(interceptor);
    }

    // Optional dlopen/dlsym probe when AERON_DRIVER_DYNAMIC_LIBRARIES specifies native libraries.
    #[cfg(unix)]
    if probe_dynamic_symbol(symbol, dynamic_libraries) {
        return Err(AeronError::Configuration(format!(
            "found external C symbol '{symbol}' in dynamic library, which requires Rust InterceptorFactory registration"
        )));
    }

    Err(AeronError::Configuration(format!(
        "unknown UDP channel interceptor symbol '{symbol}'"
    )))
}

#[cfg(unix)]
fn probe_dynamic_symbol(symbol: &str, libraries: &[String]) -> bool {
    let Ok(c_sym) = std::ffi::CString::new(symbol) else {
        return false;
    };
    unsafe {
        if !libc::dlsym(libc::RTLD_DEFAULT, c_sym.as_ptr()).is_null() {
            return true;
        }
        for lib in libraries {
            if let Ok(c_lib) = std::ffi::CString::new(lib.as_str()) {
                let handle = libc::dlopen(c_lib.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
                if !handle.is_null() {
                    let found = !libc::dlsym(handle, c_sym.as_ptr()).is_null();
                    libc::dlclose(handle);
                    if found {
                        return true;
                    }
                }
            }
        }
    }
    false
}
