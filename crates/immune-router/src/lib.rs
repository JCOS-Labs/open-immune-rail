//! Active reverse proxy, route monitoring, bounded response inspection,
//! route splitting and Blue/Green selection.

pub mod inspect;
pub mod proxy;

pub use inspect::{
    InspectConfig, InspectEngine, OutboundVerdict, RequestContext, inspect_outbound_response,
};
pub use proxy::{ProxyUpstreams, build_immune_proxy_router};
