//! Serving by name what other devices of a namespace fetch from this one:
//! the trust-context versions it holds ([`PublishedContexts`], RDR), the
//! person encryption packets of those namespaces (`<ns>/32=enc`, served
//! beside them) and its own certificates ([`OwnCertificates`]).

mod certificates;
mod contexts;
pub(crate) mod enc;

pub use certificates::OwnCertificates;
pub use contexts::{
    ContextPublisher, HELD_ROUTE_COST, METADATA_FRESHNESS, PublishedContexts, PublisherBypass,
    forget_cached_contexts, forget_cached_metadata, prepare,
};
