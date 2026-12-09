pub mod codegen;
pub mod discovery;
pub mod mapper;
pub mod schema;

pub use codegen::{emit_adapter_trait, emit_file_watches, emit_proxy_trait};
pub use discovery::DiscoveredElements;
pub use mapper::{
    plan_adapter, plan_proxy, AdapterConfig, AdapterPlan, OfferStrategy, ProxyConfig, ProxyPlan,
};
pub use schema::{parse_schema_xml, MessageSchema, SchemaRegistry};
