//! A share of the proxy for each application, so that one that sends more
//! than it gets answered does not lock out the others.
//!
//! Applications are told apart by their client certificate. Without mTLS there
//! is nothing to go by, and only the limits for all requests apply.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{tls::Caller, BodyMemory};

/// Hands out the shares. Cheap to clone.
#[derive(Clone)]
pub struct Callers(Arc<Inner>);

struct Inner {
    requests: usize,
    memory: usize,
    active: Mutex<HashMap<String, Weak<Share>>>,
}

struct Share {
    slots: Arc<Semaphore>,
    memory: BodyMemory,
}

/// What one request occupies of its caller's share. While one of these is
/// around, so is the share.
pub(crate) struct Place {
    _slot: OwnedSemaphorePermit,
    _memory: OwnedSemaphorePermit,
    _share: Arc<Share>,
}

impl Callers {
    /// Each may have `requests` in flight, with bodies of `memory` bytes.
    pub fn new(requests: usize, memory: usize) -> Self {
        Self(Arc::new(Inner {
            requests: requests.max(1),
            memory,
            active: Mutex::default(),
        }))
    }

    /// Wait for a place for a request of this caller.
    pub(crate) async fn enter(&self, caller: &Caller, bytes: u64) -> Place {
        let share = self.share(caller);
        let slot = share.slots.clone().acquire_owned().await;
        Place {
            _slot: slot.expect("never closed"),
            _memory: share.memory.reserve(bytes).await,
            _share: share,
        }
    }

    fn share(&self, caller: &Caller) -> Arc<Share> {
        // instances of one application have different certificates
        let id = match caller.name.as_str() {
            "" => &caller.cert_sha256,
            name => name,
        };
        let mut active = self.0.active.lock().expect("callers mutex");
        if let Some(share) = active.get(id).and_then(Weak::upgrade) {
            return share;
        }
        active.retain(|_, share| share.strong_count() > 0);
        let share = Arc::new(Share {
            slots: Arc::new(Semaphore::new(self.0.requests)),
            memory: BodyMemory::new(self.0.memory),
        });
        active.insert(id.to_owned(), Arc::downgrade(&share));
        share
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn caller(name: &str, cert: &str) -> Caller {
        Caller {
            name: name.into(),
            cert_sha256: cert.into(),
        }
    }

    #[tokio::test]
    async fn a_share_belongs_to_the_application() {
        let callers = Callers::new(2, 1 << 20);
        let full = |c: Caller| {
            let callers = callers.clone();
            async move {
                let wait = Duration::from_millis(30);
                tokio::time::timeout(wait, callers.enter(&c, 10))
                    .await
                    .is_err()
            }
        };
        let first = callers.enter(&caller("loans", "1"), 10).await;
        let _second = callers.enter(&caller("loans", "2"), 10).await;
        assert!(full(caller("loans", "3")).await);
        assert!(!full(caller("cards", "4")).await);
        drop(first);
        assert!(!full(caller("loans", "3")).await);

        // unnamed certificates are not one application
        let _a = callers.enter(&caller("", "5"), 1 << 20).await;
        assert!(full(caller("", "5")).await, "memory is shared out too");
        assert!(!full(caller("", "6")).await);
        assert!(callers.0.active.lock().unwrap().len() <= 4);
    }
}
