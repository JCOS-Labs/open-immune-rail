//! Zero-downtime active reverse proxy, <50 us inline RASP, dynamic IP/JA4
//! quarantine, surgical per-route splitting, and Blue/Green cell failover.

pub mod inspect;
pub mod proxy;

pub use inspect::{InspectConfig, InspectEngine, RequestContext};
pub use proxy::{ProxyUpstreams, build_immune_proxy_router};
