//! An Interest whose only upstream is gone is sent again, to whoever else its name is routed to.
//!
//! Its downstreams are not told that the upstream went (no Nack): to them `NoRoute` is an answer,
//! "it is not to be had there". A query ends with it, a certificate counts as absent for a while,
//! and a group's Sync Interest is not repeated for it, where the same thing asked a moment later,
//! or over the link that took the lost one's place, is answered. With nobody else to ask the
//! Interest stays pending, as NFD leaves it, and leaves with the next repeat of it
//! ([`PitEntry::upstream_lost`]).
//!
//! A signed Interest is left to who signed it: a command may have been carried out and only its
//! answer lost, and the same signature a second time is refused as a replay, by its producer
//! (management) or by a forwarder on the way.
//!
//! [`PitEntry::upstream_lost`]: ndn_store::PitEntry::upstream_lost

use smallvec::SmallVec;
use tracing::debug;

use ndn_packet::Interest;
use ndn_store::{InRecord, PitToken};
use ndn_transport::FaceId;

use super::PacketDispatcher;
use crate::observability::targets as t;
use crate::pipeline::{Action, DecodedPacket, PacketContext};
use crate::stages::pit::{AsksPastTag, OwnAskTag};
use crate::stages::strategy::LostUpstreamTag;

impl PacketDispatcher {
    /// Send the Interest of the PIT entry `token` again, which had gone to the face `lost` alone.
    /// The strategy decides as for an Interest that comes in now, without that face, whose routes
    /// may outlive it.
    pub(super) async fn ask_again(&self, token: PitToken, lost: FaceId) {
        let pit = &self.strategy.pit;
        let waiting = pit.with_entry(&token, |e| {
            // Not if a repeat of it went out meanwhile.
            let lost = e.upstream_lost.is_some() && e.out_records.is_empty();
            lost.then(|| (e.name.clone(), e.in_records.clone()))
        });
        let Some((name, waiting)) = waiting.flatten() else {
            return;
        };
        let answers_own = |f: FaceId| {
            let face = self.face_table.get(f);
            face.is_some_and(|f| f.receives_answer_tokens())
        };
        let now = self.strategy.runtime.unix_nanos();
        // The newest first: it lives longest. The next one if the strategy sends nothing for it,
        // whose own face may be the only one left to ask.
        // Not one that was for the lost face alone.
        let asks = |r: &&InRecord| r.expires_at > now && !r.pinned;
        for r in waiting.iter().rev().filter(asks) {
            let from = FaceId(r.face_id);
            let sent = pit.with_entry(&token, |e| {
                let to = e.out_records.iter().map(|o| FaceId(o.face_id));
                e.upstream_lost
                    .is_none()
                    .then(|| to.collect::<SmallVec<[FaceId; 4]>>())
            });
            let answerers = match sent {
                None => return,
                Some(None) => None,
                Some(Some(mut to)) => {
                    // Sent: the others wait for that one, except at a program that answers each
                    // on its own.
                    to.retain(|f| answers_own(*f));
                    if to.is_empty() {
                        return;
                    }
                    if !self.is_local_face(from) {
                        continue;
                    }
                    Some(to)
                }
            };
            let Some(mut ctx) = rebuilt(r, &name, r.nonce, now) else {
                return;
            };
            if matches!(&ctx.packet, DecodedPacket::Interest(i) if i.sig_info().is_some()) {
                return;
            }
            let past = self.face_states.get(&from).and_then(|s| s.asks_past());
            let to = self.strategy.fib_lookup_name(&mut ctx, &name);
            let Some((_, fib)) = self.strategy.fib.lpm_past(&to, past.flatten()) else {
                continue;
            };
            let mut others: SmallVec<[FaceId; 4]> =
                fib.nexthops.iter().map(|n| n.face_id).collect();
            others.retain(|f| *f != lost && Some(*f) != past.flatten());
            if others.is_empty() {
                continue;
            }
            // Who is asked now may have had the Interest from the lost face, and would take its
            // nonce on another for a loop. A program that answers each asker on its own knows an
            // asker by the nonce, and had it from nobody else.
            if !others.iter().any(|f| answers_own(*f)) {
                let fresh = ndn_packet::encode::next_nonce();
                pit.with_entry_mut(&token, |e| e.nonces_seen.push(fresh));
                let Some(renewed) = rebuilt(r, &name, fresh, now) else {
                    return;
                };
                ctx = renewed;
            }
            ctx.pit_token = Some(token);
            ctx.tags.insert(LostUpstreamTag(lost));
            if let Some(past) = past {
                ctx.tags.insert(AsksPastTag(past));
            }
            if let Some(answerers) = answerers {
                ctx.tags.insert(OwnAskTag {
                    answerers,
                    retransmission: false,
                });
            }
            // Anything else the strategy says is no send, and nobody is told.
            if let action @ Action::Send(..) = self.strategy.process(ctx).await {
                debug!(target: t::FWD_STRATEGY, face=%from, %name, %lost, "asked again: the face it had been sent to is gone");
                self.dispatch_action(action).await;
            }
        }
    }
}

/// The Interest of the in-record `r` of the entry `name`, with `nonce`, for the time it has left.
fn rebuilt(r: &InRecord, name: &ndn_packet::Name, nonce: u32, now: u64) -> Option<PacketContext> {
    let left = (r.expires_at - now).div_ceil(1_000_000);
    let wire = ndn_packet::Nack::pending_interest_wire(
        name,
        &r.selector,
        nonce,
        left,
        &r.forwarding,
        r.parameters.as_ref(),
    );
    let interest = Interest::decode(wire.clone()).ok()?;
    let mut ctx = PacketContext::new(wire, FaceId(r.face_id), now);
    ctx.name = Some(interest.name.clone());
    ctx.packet = DecodedPacket::Interest(Box::new(interest));
    Some(ctx)
}
