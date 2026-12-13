//! Zero-downtime active reverse proxy, <50 us inline RASP, zero-day exploration
//! velocity detector, outbound exfiltration circuit breaker, surgical per-route
//! splitting, and Blue/Green cell failover.

pub mod inspect;
pub mod proxy;

pub use inspect::{
    InspectConfig, InspectEngine, OutboundVerdict, RequestContext, inspect_outbound_response,
};
pub use proxy::{ProxyUpstreams, build_immune_proxy_router};
