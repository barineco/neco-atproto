// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use super::{
    store::{NonceKey, OAuthSessionStore, OAuthStoreFailure},
    values::{DpopNonce, Nonces},
};

pub trait NonceAccess {
    fn get(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure>;
    fn put(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure>;
}

impl NonceAccess for Nonces {
    fn get(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        Ok(self.get_by_key(key).cloned())
    }

    fn put(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        self.put_by_key(key, nonce.clone());
        Ok(())
    }
}

pub struct StoreNonces<'a, S: OAuthSessionStore + ?Sized> {
    store: &'a mut S,
}

impl<'a, S: OAuthSessionStore + ?Sized> StoreNonces<'a, S> {
    pub fn new(store: &'a mut S) -> Self {
        Self { store }
    }
}

impl<S: OAuthSessionStore + ?Sized> NonceAccess for StoreNonces<'_, S> {
    fn get(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        self.store.read_nonce(key)
    }

    fn put(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        self.store.write_nonce(key, nonce)
    }
}
