//! What a device does when a checkpoint shows that the face a frame came over delivered a forgery
//! (docs/specs/channel.md): it asks its forwarder to **bar** that face from carrying channel frames.
//!
//! The `ingress` a frame is delivered with is the forwarder's face id, and it is the number
//! [`IngressBar::bar`] takes back.

/// Bars a face from carrying channel frames.
pub(crate) trait IngressBar: Send + Sync {
    /// Bar the face `ingress` (the number frames were delivered with) from channel frames, for as
    /// long as the forwarder says. Never blocks; a bar that cannot be applied is the
    /// implementation's to report.
    fn bar(&self, ingress: u64);
}
