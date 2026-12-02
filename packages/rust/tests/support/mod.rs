#![allow(clippy::result_large_err)]
#![allow(dead_code)]

use neco_atproto_xrpc::{
    instruction_digest, CausalIdentity, ExecutionFailure, OperationExecution, OperationExecutor,
};
use necoherence::network_effect::{
    observe, observe_start, prepare, send_command, AdapterObservation, AttemptIdentity,
    AttemptInput, CommandStep, EffectStatus, HeaderProvenance, HostConfiguration, HostFailure,
    HostObservation, HostStage, HttpWireInstruction, NetworkHostFailure, NetworkState, NetworkStep,
    PrepareStep, RawHeaderField, RawHttpResponse, StartObservation, UnknownEffectReason,
};
use necoherence::request_progression::{ExecutionHandle, RequestIdentity};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedOperation {
    pub descriptor_id: String,
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct MockExecutor {
    endpoint: String,
    requests: Arc<Mutex<Vec<CapturedOperation>>>,
    responses: Arc<Mutex<Vec<Result<MockResponse, String>>>>,
}

impl MockExecutor {
    pub fn new(
        responses: Vec<Result<MockResponse, String>>,
    ) -> (Self, Arc<Mutex<Vec<CapturedOperation>>>) {
        Self::with_endpoint("https://pds.example", responses)
    }

    pub fn with_endpoint(
        endpoint: impl Into<String>,
        responses: Vec<Result<MockResponse, String>>,
    ) -> (Self, Arc<Mutex<Vec<CapturedOperation>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                endpoint: endpoint.into(),
                requests: Arc::clone(&requests),
                responses: Arc::new(Mutex::new(responses)),
            },
            requests,
        )
    }
}

impl OperationExecutor for MockExecutor {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn execute(
        &mut self,
        operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure> {
        self.requests
            .lock()
            .push(captured(operation_id, &instruction));
        let response = self.responses.lock().remove(0);
        execute_observation(operation_id, instruction, response)
    }
}

pub fn mock_response(
    status: u16,
    headers: BTreeMap<String, String>,
    body: impl Into<Vec<u8>>,
) -> Result<MockResponse, String> {
    Ok(MockResponse {
        status,
        headers,
        body: body.into(),
    })
}

fn captured(operation_id: &str, instruction: &HttpWireInstruction) -> CapturedOperation {
    let path = instruction
        .target
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|index| &rest[index..]))
        .unwrap_or(instruction.target.as_str())
        .to_owned();
    CapturedOperation {
        descriptor_id: operation_id.to_owned(),
        method: instruction.method.clone(),
        path,
        headers: instruction
            .headers
            .iter()
            .filter_map(|header| {
                String::from_utf8(header.value.clone())
                    .ok()
                    .map(|value| (header.name.clone(), value))
            })
            .collect(),
        body: instruction.body.clone(),
    }
}

fn execute_observation(
    operation_id: &str,
    instruction: HttpWireInstruction,
    response: Result<MockResponse, String>,
) -> Result<OperationExecution, ExecutionFailure> {
    let attempt = AttemptIdentity {
        logical: RequestIdentity {
            kind: operation_id.to_owned(),
            provenance: "pack-rust-test-executor@1".to_owned(),
            revision: 0u8.into(),
        },
        ordinal: 0u8.into(),
    };
    let configuration = HostConfiguration {
        request_body_limit: 16_777_216u64.into(),
        response_body_limit: 16_777_216u64.into(),
        cancellation: None,
        monotonic_clock: None,
    };
    let input = AttemptInput {
        attempt: attempt.clone(),
        instruction: instruction.clone(),
        deadline: None,
        configuration: configuration.clone(),
    };
    let (state, prepared) = match prepare(NetworkState::default(), std::sync::Arc::new(input)) {
        PrepareStep::Prepared(state, prepared) => (state, prepared),
        PrepareStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
    };
    let (state, _) = match send_command(state, prepared.clone()) {
        CommandStep::CommandReady(state, command) => (state, command),
        CommandStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
    };
    let handle = ExecutionHandle {
        value: std::sync::Arc::<str>::from(format!("test:{operation_id}")),
    };
    let state = match observe_start(
        state,
        prepared,
        StartObservation::Started {
            attempt: attempt.clone(),
            handle: handle.clone(),
        },
    ) {
        NetworkStep::Started(state, _) => state,
        NetworkStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
        _ => unreachable!("matching start observation starts the attempt"),
    };
    let observation = match response {
        Ok(response) => AdapterObservation::ResponseObservation {
            attempt: attempt.clone(),
            handle: handle.clone(),
            source_sequence: None,
            response: RawHttpResponse {
                status: response.status.into(),
                headers: response
                    .headers
                    .into_iter()
                    .map(|(name, value)| RawHeaderField {
                        name,
                        value: value.into_bytes(),
                    })
                    .collect(),
                body: response.body,
            },
            provenance: HeaderProvenance::LibraryObserved,
            effect: EffectStatus::Unknown {
                reason: UnknownEffectReason::ProtocolWitnessMissing,
            },
        },
        Err(_) => AdapterObservation::FailureObservation {
            attempt: attempt.clone(),
            handle: handle.clone(),
            source_sequence: None,
            failure: NetworkHostFailure {
                attempt: attempt.clone(),
                stage: HostStage::ResponseHeaders,
                configuration,
                cause: HostFailure::HostRuntimeFailure,
            },
            effect: EffectStatus::Unknown {
                reason: UnknownEffectReason::HostFailure,
            },
        },
    };
    match observe(
        state,
        HostObservation::Delivered {
            delivery: 0u8.into(),
            observation,
        },
    ) {
        NetworkStep::Terminal(state, settled) => Ok(OperationExecution {
            ledger_record_count: necoherence::network_effect::network_attempts(&state).len(),
            issued_command_count: 1,
            causal_identity: CausalIdentity {
                attempt,
                instruction_digest: instruction_digest(&instruction)?,
                handle: Some(handle),
            },
            state,
            terminal: settled.terminal,
        }),
        NetworkStep::Rejected(_, failure) => Err(ExecutionFailure::Reducer(failure)),
        _ => unreachable!("the first delivery settles the attempt"),
    }
}
