use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{Signer, TrustError};

use crate::{BoxFuture, PacketSigner};

/// A [`PacketSigner`] over a key this process holds. It signs whatever its caller built; scope
/// is the agent's job (signer.md), not this type's.
pub struct LocalSigner<S: Signer> {
    signer: Arc<S>,
}

impl<S: Signer> LocalSigner<S> {
    pub fn new(s: Arc<S>) -> Self {
        Self { signer: s }
    }

    async fn sign_data(&self, data: DataBuilder) -> Result<Bytes, Refused> {
        let signer = &*self.signer;
        data.sign_fallible(signer.sig_type(), Some(self.key()), |region| {
            let region = region.to_vec();
            async move { signer.sign(&region).await }
        })
        .await
        .map_err(refused)
    }
}

/// `KeyStore` is `FixLocal` 1; any other trust error is `FixLocal` 2. `why` is the error's text.
fn refused(e: TrustError) -> Refused {
    let n = match e {
        TrustError::KeyStore(_) => 1,
        _ => 2,
    };
    Refused {
        reason: Reason::new(NextStep::FixLocal, n),
        why: e.to_string(),
        retry_after_ms: None,
    }
}

impl<S: Signer> PacketSigner for LocalSigner<S> {
    fn key(&self) -> &Name {
        self.signer
            .cert_name()
            .unwrap_or_else(|| self.signer.key_name())
    }

    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(self.sign_data(data))
    }

    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move {
            let mut packets = Vec::with_capacity(data.len());
            for d in data {
                packets.push(self.sign_data(d).await?);
            }
            Ok(packets)
        })
    }

    /// Refuses (`FixRequest` 1) an Interest whose first name component has TLV type 7: its
    /// signed region starts with a Name TLV, so it reads as a Data value and its signature would
    /// verify as a Data under this key. The key is not asked.
    fn sign_interest<'a>(
        &'a self,
        interest: InterestBuilder,
    ) -> BoxFuture<'a, Result<Bytes, Refused>> {
        let signer = &*self.signer;
        Box::pin(async move {
            interest
                .sign_fallible(signer.sig_type(), Some(self.key()), |region| {
                    let region = region.to_vec();
                    async move {
                        if region.first() == Some(&NAME_TLV) {
                            return Err(reads_as_data());
                        }
                        signer.sign(&region).await.map_err(refused)
                    }
                })
                .await
        })
    }
}

/// TLV type of a Name; the first TLV of every Data value.
const NAME_TLV: u8 = 0x07;

fn reads_as_data() -> Refused {
    Refused {
        reason: Reason::new(NextStep::FixRequest, 1),
        why: "this Interest's first name component has TLV type 7 (Name), so its signature \
              would also verify as a Data packet; begin its name with an ordinary component"
            .into(),
        retry_after_ms: None,
    }
}

/// Shows the KeyLocator name only; never key material.
impl<S: Signer> fmt::Debug for LocalSigner<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSigner")
            .field("key", self.key())
            .finish_non_exhaustive()
    }
}
