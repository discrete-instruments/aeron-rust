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
        let dyn_libs = parse_symbol_list(ctx.dynamic_libraries());

        if !dyn_libs.is_empty() && ctx.custom_interceptor_factories().is_empty() {
            return Err(AeronError::Configuration(format!(
                "aeron.driver.dynamic.libraries ({}) configured without any registered Rust InterceptorFactory; dynamic C ABI library loading is unsupported",
                dyn_libs.join(",")
            )));
        }

        if out_syms.is_empty() && in_syms.is_empty() {
            return Ok(Arc::new(Self::default()));
        }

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
        let out_has_ats = outgoing.iter().any(|i| i.is_ats());
        let in_has_ats = incoming.iter().any(|i| i.is_ats());
        if out_has_ats != in_has_ats {
            return Err(AeronError::Configuration(
                "ATS channel interceptor must be registered in both outgoing and incoming chains"
                    .into(),
            ));
        }
        let has_ats = out_has_ats;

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

pub fn notify_transport_unique(
    outgoing: &[Arc<dyn ChannelInterceptor>],
    incoming: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    event: NotificationType,
) {
    let mut seen = HashSet::new();
    for i in outgoing.iter().chain(incoming.iter()) {
        let ptr = Arc::as_ptr(i) as *const () as usize;
        if seen.insert(ptr) {
            i.on_transport_notification(transport, event);
        }
    }
}

pub fn notify_destination_removed_unique(
    outgoing: &[Arc<dyn ChannelInterceptor>],
    incoming: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    destination: SocketAddr,
) {
    let mut seen = HashSet::new();
    for i in outgoing.iter().chain(incoming.iter()) {
        let ptr = Arc::as_ptr(i) as *const () as usize;
        if seen.insert(ptr) {
            i.on_destination_removed(transport, destination);
        }
    }
}

pub fn any_interceptor_needs_setup(
    outgoing: &[Arc<dyn ChannelInterceptor>],
    incoming: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    session_id: i32,
    stream_id: i32,
) -> bool {
    let mut seen = HashSet::new();
    for i in outgoing.iter().chain(incoming.iter()) {
        let ptr = Arc::as_ptr(i) as *const () as usize;
        if seen.insert(ptr) && i.needs_setup(transport, session_id, stream_id) {
            return true;
        }
    }
    false
}

pub fn any_interceptor_needs_urgent_setup(
    outgoing: &[Arc<dyn ChannelInterceptor>],
    incoming: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    session_id: i32,
    stream_id: i32,
) -> bool {
    let mut seen = HashSet::new();
    for i in outgoing.iter().chain(incoming.iter()) {
        let ptr = Arc::as_ptr(i) as *const () as usize;
        if seen.insert(ptr) && i.needs_urgent_setup(transport, session_id, stream_id) {
            return true;
        }
    }
    false
}

#[inline]
pub fn zero_slice_fenced(buf: &mut [u8]) {
    if !buf.is_empty() {
        for b in buf.iter_mut() {
            // Volatile write prevents LLVM dead-store elimination on scratch zeroization.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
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
    run_outgoing_chain_into_skip(chain, transport, dest, packet, now_ns, scratch, None)
}

#[inline]
pub fn run_outgoing_chain_into_skip<'a>(
    chain: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    dest: SocketAddr,
    packet: &'a [u8],
    now_ns: i64,
    scratch: &'a mut Vec<u8>,
    skip_ptr: Option<usize>,
) -> Result<Option<&'a [u8]>> {
    if chain.is_empty() {
        return Ok(Some(packet));
    }
    if chain.len() == 1 {
        if let Some(skip) = skip_ptr {
            if (Arc::as_ptr(&chain[0]) as *const () as usize) == skip {
                return Ok(Some(packet));
            }
        }
        return match chain[0].on_outgoing_into(transport, dest, packet, now_ns, scratch)? {
            OutgoingIntoDecision::PassThrough => Ok(Some(packet)),
            OutgoingIntoDecision::Replaced => Ok(Some(scratch.as_slice())),
            OutgoingIntoDecision::Drop => Ok(None),
        };
    }
    let mut use_scratch = false;
    let mut alt = Vec::new();
    for interceptor in chain {
        if let Some(skip) = skip_ptr {
            if (Arc::as_ptr(interceptor) as *const () as usize) == skip {
                continue;
            }
        }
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
            OutgoingIntoDecision::Drop => {
                zero_slice_fenced(&mut alt);
                return Ok(None);
            }
        }
    }
    zero_slice_fenced(&mut alt);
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

#[derive(Debug, PartialEq, Eq)]
pub enum IncomingChainIntoOutcomeEx<'a> {
    Deliver(&'a [u8]),
    Drop {
        reply: Option<(SocketAddr, Vec<u8>)>,
        origin_ptr: Option<usize>,
    },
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
    match run_incoming_chain_into_ex(chain, transport, src, packet, now_ns, scratch)? {
        IncomingChainIntoOutcomeEx::Deliver(p) => Ok(IncomingChainIntoOutcome::Deliver(p)),
        IncomingChainIntoOutcomeEx::Drop { reply, .. } => {
            Ok(IncomingChainIntoOutcome::Drop { reply })
        }
    }
}

#[inline]
pub fn run_incoming_chain_into_ex<'a>(
    chain: &[Arc<dyn ChannelInterceptor>],
    transport: &TransportMetadata,
    src: SocketAddr,
    packet: &'a [u8],
    now_ns: i64,
    scratch: &'a mut Vec<u8>,
) -> Result<IncomingChainIntoOutcomeEx<'a>> {
    if chain.is_empty() {
        return Ok(IncomingChainIntoOutcomeEx::Deliver(packet));
    }
    if chain.len() == 1 {
        let origin_ptr = Arc::as_ptr(&chain[0]) as *const () as usize;
        return match chain[0].on_incoming_into(transport, src, packet, now_ns, scratch)? {
            IncomingIntoDecision::PassThrough => Ok(IncomingChainIntoOutcomeEx::Deliver(packet)),
            IncomingIntoDecision::Replaced => {
                Ok(IncomingChainIntoOutcomeEx::Deliver(scratch.as_slice()))
            }
            IncomingIntoDecision::Drop { reply } => Ok(IncomingChainIntoOutcomeEx::Drop {
                reply,
                origin_ptr: Some(origin_ptr),
            }),
        };
    }
    let mut use_scratch = false;
    let mut alt = Vec::new();
    for interceptor in chain {
        let origin_ptr = Arc::as_ptr(interceptor) as *const () as usize;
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
            IncomingIntoDecision::Drop { reply } => {
                zero_slice_fenced(&mut alt);
                return Ok(IncomingChainIntoOutcomeEx::Drop {
                    reply,
                    origin_ptr: Some(origin_ptr),
                });
            }
        }
    }
    zero_slice_fenced(&mut alt);
    Ok(IncomingChainIntoOutcomeEx::Deliver(if use_scratch {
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
fn probe_dynamic_symbol(symbol: &str, _libraries: &[String]) -> bool {
    let Ok(c_sym) = std::ffi::CString::new(symbol) else {
        return false;
    };
    unsafe { !libc::dlsym(libc::RTLD_DEFAULT, c_sym.as_ptr()).is_null() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeron_common::clock::SystemEpochClock;
    use aeron_common::concurrent::counters::{COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH};
    use aeron_common::concurrent::AlignedBuffer;
    use aeron_common::interceptor::{IncomingDecision, OutgoingDecision};
    use std::net::SocketAddr;

    struct DummyAtsInterceptor;
    impl ChannelInterceptor for DummyAtsInterceptor {
        fn name(&self) -> &'static str {
            "dummy-ats"
        }
        fn is_ats(&self) -> bool {
            true
        }
        fn on_outgoing(
            &self,
            _meta: &TransportMetadata,
            _dst: SocketAddr,
            _packet: &[u8],
            _now_ns: i64,
        ) -> Result<OutgoingDecision> {
            Ok(OutgoingDecision::PassThrough)
        }
        fn on_incoming(
            &self,
            _meta: &TransportMetadata,
            _src: SocketAddr,
            _packet: &[u8],
            _now_ns: i64,
        ) -> Result<IncomingDecision> {
            Ok(IncomingDecision::PassThrough)
        }
    }

    #[test]
    fn interceptor_chains_load_rejects_asymmetric_ats_registration() {
        let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 16);
        let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 16);
        let mut cm = unsafe {
            CountersManager::new(
                meta.as_atomic_buffer(),
                vals.as_atomic_buffer(),
                Arc::new(SystemEpochClock),
                0,
            )
        }
        .unwrap();

        let factory: crate::context::InterceptorFactory =
            Arc::new(|_, _| Ok(Arc::new(DummyAtsInterceptor) as Arc<dyn ChannelInterceptor>));

        let ctx_out_only = Context::new()
            .register_interceptor_factory("dummy-ats", Arc::clone(&factory))
            .set_outgoing_interceptors("dummy-ats");
        let err = InterceptorChains::load(&ctx_out_only, &mut cm)
            .err()
            .expect("asymmetric outgoing-only ATS must fail");
        assert!(matches!(err, AeronError::Configuration(_)));

        let ctx_in_only = Context::new()
            .register_interceptor_factory("dummy-ats", Arc::clone(&factory))
            .set_incoming_interceptors("dummy-ats");
        let err = InterceptorChains::load(&ctx_in_only, &mut cm)
            .err()
            .expect("asymmetric incoming-only ATS must fail");
        assert!(matches!(err, AeronError::Configuration(_)));

        let ctx_both = Context::new()
            .register_interceptor_factory("dummy-ats", factory)
            .set_outgoing_interceptors("dummy-ats")
            .set_incoming_interceptors("dummy-ats");
        assert!(InterceptorChains::load(&ctx_both, &mut cm).is_ok());
    }

    #[test]
    fn interceptor_properties_dynlibs_and_case_insensitive_uri_ats() {
        use aeron_common::properties::PropertyStore;
        use crate::udp_channel::UdpChannel;

        let mut props = PropertyStore::new();
        props.set_override("aeron.udp.channel.outgoing.interceptors", "custom-a");
        props.set_override("aeron.udp.channel.incoming.interceptors", "custom-b");
        props.set_override("aeron.driver.dynamic.libraries", "/opt/libcustom.so");
        let ctx = Context::from_property_store(&props).unwrap();
        assert_eq!(ctx.outgoing_interceptors(), "custom-a");
        assert_eq!(ctx.incoming_interceptors(), "custom-b");
        assert_eq!(ctx.dynamic_libraries(), "/opt/libcustom.so");

        let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 16);
        let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 16);
        let mut cm = unsafe {
            CountersManager::new(
                meta.as_atomic_buffer(),
                vals.as_atomic_buffer(),
                Arc::new(SystemEpochClock),
                0,
            )
        }
        .unwrap();
        let dyn_only = Context::new().set_dynamic_libraries("libfoo.so");
        let err = InterceptorChains::load(&dyn_only, &mut cm)
            .err()
            .expect("dynamic_libraries without Rust factory must fail");
        assert!(matches!(err, AeronError::Configuration(_)));

        assert!(UdpChannel::parse("aeron:udp?endpoint=127.0.0.1:40123|ATS=true").is_err());
        let dup_uri = UdpChannel::parse("aeron:udp?endpoint=127.0.0.1:40123|ats=true|ATS=false");
        assert!(dup_uri.is_err());
    }
}
