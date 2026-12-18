use super::*;
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Default, Debug)]
pub struct OAuthCancellationSignal(Arc<AtomicBool>);
impl OAuthCancellationSignal {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}
#[derive(Clone, Debug)]
pub struct OAuthExecutionControl {
    pub timeout: Duration,
    pub cancellation: OAuthCancellationSignal,
}
impl Default for OAuthExecutionControl {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            cancellation: OAuthCancellationSignal::default(),
        }
    }
}
pub(super) struct Scope {
    pub deadline: Duration,
    pub control: OAuthExecutionControl,
    pub operation: OAuthOperation,
}
pub(super) struct Runtime {
    epoch: Instant,
    #[cfg(test)]
    pub finite: Option<Finite>,
}
#[cfg(test)]
pub(super) struct Finite {
    pub monotonic: std::collections::VecDeque<Duration>,
    pub utc: std::collections::VecDeque<u64>,
    pub entropy: std::collections::VecDeque<Vec<u8>>,
    pub identities: std::collections::VecDeque<[u8; 24]>,
}
impl Default for Runtime {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            #[cfg(test)]
            finite: None,
        }
    }
}
impl Runtime {
    fn failure(kind: OAuthFailureKind) -> OAuthFailure {
        OAuthFailure::new(OAuthOperation::Decode, OAuthStage::Runtime, kind)
    }
    fn failure_with_source(
        kind: OAuthFailureKind,
        field: &'static str,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> OAuthFailure {
        let mut f = Self::failure(kind);
        f.cause.field = Some(field);
        f.cause.source = Some(Arc::new(source));
        f
    }
    pub fn monotonic(&mut self) -> Result<Duration, OAuthFailure> {
        #[cfg(test)]
        if let Some(f) = &mut self.finite {
            return f
                .monotonic
                .pop_front()
                .ok_or_else(|| Self::failure(OAuthFailureKind::Clock));
        }
        Ok(self.epoch.elapsed())
    }
    pub fn utc(&mut self) -> Result<u64, OAuthFailure> {
        #[cfg(test)]
        if let Some(f) = &mut self.finite {
            return f
                .utc
                .pop_front()
                .ok_or_else(|| Self::failure(OAuthFailureKind::Clock));
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|cause| Self::failure_with_source(OAuthFailureKind::Clock, "utc", cause))
    }
    pub fn random(&mut self, n: usize) -> Result<Vec<u8>, OAuthFailure> {
        #[cfg(test)]
        if let Some(f) = &mut self.finite {
            return f
                .entropy
                .pop_front()
                .filter(|v| v.len() == n)
                .ok_or_else(|| Self::failure(OAuthFailureKind::Entropy));
        }
        let mut b = vec![0; n];
        if let Err(err) = SystemRandom::new().fill(&mut b) {
            let _err = err;
            return Err(Self::failure(OAuthFailureKind::Entropy));
        }
        Ok(b)
    }
    pub fn identity(&mut self) -> Result<OAuthDispatchId, OAuthFailure> {
        #[cfg(test)]
        if let Some(f) = &mut self.finite {
            return f
                .identities
                .pop_front()
                .map(|b| OAuthDispatchId(neco_base64::encode_url(&b)))
                .ok_or_else(|| Self::failure(OAuthFailureKind::Identity));
        }
        Ok(OAuthDispatchId(neco_base64::encode_url(&self.random(24)?)))
    }
    pub fn key(&mut self) -> Result<Vec<u8>, OAuthFailure> {
        #[cfg(test)]
        if let Some(f) = &mut self.finite {
            let bytes = f
                .entropy
                .pop_front()
                .ok_or_else(|| Self::failure(OAuthFailureKind::Entropy))?;
            Self::restore_key(&bytes)?;
            return Ok(bytes);
        }
        match EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()) {
            Ok(d) => Ok(d.as_ref().to_vec()),
            Err(err) => {
                let _err = err;
                Err(Self::failure(OAuthFailureKind::Entropy))
            }
        }
    }
    pub fn restore_key(bytes: &[u8]) -> Result<EcdsaKeyPair, OAuthFailure> {
        match EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            bytes,
            &SystemRandom::new(),
        ) {
            Ok(pair) => Ok(pair),
            Err(err) => {
                let _err = err;
                Err(Self::failure(OAuthFailureKind::Crypto))
            }
        }
    }
    pub fn sign(
        &mut self,
        key: &EcdsaKeyPair,
        input: &[u8],
    ) -> Result<neco_atproto_identity::EcdsaSignature, OAuthFailure> {
        let sig = match key.sign(&SystemRandom::new(), input) {
            Ok(sig) => sig,
            Err(err) => {
                let _err = err;
                return Err(Self::failure(OAuthFailureKind::Crypto));
            }
        };
        neco_atproto_identity::EcdsaSignature::from_bytes(sig.as_ref()).map_err(|cause| {
            let mut failure = OAuthFailure::new(
                OAuthOperation::Decode,
                OAuthStage::Crypto,
                OAuthFailureKind::Crypto,
            );
            failure.cause.source = Some(Arc::new(cause));
            failure
        })
    }
    pub fn enter(
        &mut self,
        operation: OAuthOperation,
        control: OAuthExecutionControl,
    ) -> Result<Scope, OAuthFailure> {
        let deadline = self
            .monotonic()
            .map_err(|f| f.at(operation, OAuthStage::Runtime))?
            .checked_add(control.timeout)
            .ok_or_else(|| {
                Self::failure(OAuthFailureKind::Clock).at(operation, OAuthStage::Runtime)
            })?;
        Ok(Scope {
            deadline,
            control,
            operation,
        })
    }
    pub fn remaining(&mut self, scope: &Scope) -> Result<Duration, OAuthFailure> {
        if scope.control.cancellation.is_cancelled() {
            return Err(
                Self::failure(OAuthFailureKind::Cancelled).at(scope.operation, OAuthStage::Runtime)
            );
        }
        scope
            .deadline
            .checked_sub(
                self.monotonic()
                    .map_err(|f| f.at(scope.operation, OAuthStage::Runtime))?,
            )
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                Self::failure(OAuthFailureKind::Deadline).at(scope.operation, OAuthStage::Runtime)
            })
    }
}
