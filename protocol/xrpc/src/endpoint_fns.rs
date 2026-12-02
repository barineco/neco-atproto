//! `EndpointFns`: XRPC エンドポイントの request/decode 関数ペア。

use std::marker::PhantomData;

use crate::{XrpcFailure, XrpcRequest, XrpcResponse};

#[allow(clippy::type_complexity)]
pub struct EndpointFns<P, O, E> {
    pub id: &'static str,
    pub request: fn(&P) -> Result<XrpcRequest, XrpcFailure>,
    pub decode: fn(&XrpcResponse) -> Result<O, E>,
    _marker: PhantomData<fn(&P) -> Result<O, E>>,
}

impl<P, O, E> Copy for EndpointFns<P, O, E> {}

impl<P, O, E> Clone for EndpointFns<P, O, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P, O, E> EndpointFns<P, O, E> {
    pub const fn new(
        id: &'static str,
        request: fn(&P) -> Result<XrpcRequest, XrpcFailure>,
        decode: fn(&XrpcResponse) -> Result<O, E>,
    ) -> Self {
        Self {
            id,
            request,
            decode,
            _marker: PhantomData,
        }
    }

    pub const fn id(&self) -> &'static str {
        self.id
    }
}
