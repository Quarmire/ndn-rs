//! What changed since one reader looked last.

use std::collections::HashSet;

use ndn_packet::Name;
use ndn_policy::{Changed, PolicyId};

/// The changes a reader may be behind with; past it, everything changed.
const MAX: usize = 4_096;

/// Each change once, in order. At first everything has changed.
pub struct Queue {
    all: bool,
    order: Vec<(PolicyId, Name)>,
    members: HashSet<(PolicyId, Name)>,
}

impl Default for Queue {
    fn default() -> Self {
        Queue {
            all: true,
            order: Vec::new(),
            members: HashSet::new(),
        }
    }
}

impl Queue {
    pub fn add(&mut self, changed: &Changed) {
        let these = match changed {
            Changed::These(these) if !self.all => these,
            Changed::These(_) => return,
            Changed::All => return *self = Queue::default(),
        };
        for c in these {
            if self.members.insert(c.clone()) {
                self.order.push(c.clone());
            }
        }
        if self.order.len() > MAX {
            *self = Queue::default();
        }
    }

    /// What was added since the last call.
    pub fn take(&mut self) -> Changed {
        self.members.clear();
        match std::mem::take(&mut self.all) {
            true => Changed::All,
            false => Changed::These(std::mem::take(&mut self.order)),
        }
    }
}
