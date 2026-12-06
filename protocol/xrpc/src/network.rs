use neco_sha2::{Sha256, Sha256Error};
use necoherence::network_effect::{
    network_attempts, observe, observe_start, prepare, send_command, AttemptIdentity, AttemptInput,
    CommandStep, HostConfiguration, HttpWireInstruction, NetworkFailure, NetworkState, NetworkStep,
    NetworkTerminal, PrepareStep,
};
use necoherence::request_progression::{ExecutionHandle, RequestIdentity};
use necoherence_http_adapter::UreqHttpAdapter;
use std::sync::Arc;
use std::thread;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalIdentity {
    pub attempt: AttemptIdentity,
    pub instruction_digest: String,
    pub handle: Option<ExecutionHandle>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationExecution {
    pub state: NetworkState,
    pub terminal: NetworkTerminal,
    pub ledger_record_count: usize,
    pub issued_command_count: usize,
    pub causal_identity: CausalIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionFailure {
    Reducer(NetworkFailure),
    InstructionDigest(Sha256Error),
}

impl std::fmt::Display for ExecutionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reducer(failure) => write!(f, "network execution reducer failed: {failure:?}"),
            Self::InstructionDigest(error) => write!(f, "instruction digest failed: {error}"),
        }
    }
}

impl std::error::Error for ExecutionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Reducer(_) => None,
            Self::InstructionDigest(error) => Some(error),
        }
    }
}

pub trait OperationExecutor {
    fn endpoint(&self) -> &str;

    fn execute(
        &mut self,
        operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure>;
}

pub struct HttpHostAdapter {
    endpoint: String,
    provenance: String,
    next_revision: u64,
    configuration: HostConfiguration,
    adapter: UreqHttpAdapter,
    last_execution: Option<OperationExecution>,
}

impl HttpHostAdapter {
    pub fn new(
        endpoint: impl Into<String>,
        provenance: impl Into<String>,
        configuration: HostConfiguration,
    ) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_owned(),
            provenance: provenance.into(),
            next_revision: 0,
            configuration,
            adapter: UreqHttpAdapter::default(),
            last_execution: None,
        }
    }

    pub fn last_execution(&self) -> Option<&OperationExecution> {
        self.last_execution.as_ref()
    }

    fn next_attempt(&mut self, operation_id: &str) -> AttemptIdentity {
        let revision = self.next_revision;
        self.next_revision += 1;
        AttemptIdentity {
            logical: RequestIdentity {
                kind: operation_id.to_owned(),
                provenance: self.provenance.clone(),
                revision: revision.into(),
            },
            ordinal: 0u8.into(),
        }
    }
}

impl OperationExecutor for HttpHostAdapter {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn execute(
        &mut self,
        operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure> {
        let digest = instruction_digest(&instruction)?;
        let attempt = self.next_attempt(operation_id);
        let input = AttemptInput {
            attempt: attempt.clone(),
            instruction,
            deadline: None,
            configuration: self.configuration.clone(),
        };
        let (state, prepared) = match prepare(NetworkState::default(), Arc::new(input)) {
            PrepareStep::Prepared(state, prepared) => (state, prepared),
            PrepareStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
        };
        let (state, command) = match send_command(state, prepared.clone()) {
            CommandStep::CommandReady(state, command) => (state, command),
            CommandStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
        };
        let started = self.adapter.start(command);
        let (mut state, started) = match observe_start(state, prepared, started) {
            NetworkStep::Started(state, started) => (state, started),
            NetworkStep::Terminal(state, settled) => {
                let execution =
                    operation_execution(state, settled.terminal, attempt, digest, settled.handle);
                self.last_execution = Some(execution.clone());
                return Ok(execution);
            }
            NetworkStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
            NetworkStep::Pending(_, _)
            | NetworkStep::Late(_, _, _)
            | NetworkStep::Duplicate(_, _, _) => {
                unreachable!("observe_start returns Started, Terminal, or Rejected")
            }
        };
        loop {
            let observation = self.adapter.observe(&started).map_err(|_| {
                ExecutionFailure::Reducer(NetworkFailure::UnknownAttempt {
                    attempt: attempt.clone(),
                })
            })?;
            match observe(state, observation) {
                NetworkStep::Pending(next, next_started)
                | NetworkStep::Started(next, next_started) => {
                    state = next;
                    debug_assert_eq!(next_started, started);
                    thread::yield_now();
                }
                NetworkStep::Terminal(next, settled) => {
                    let execution = operation_execution(
                        next,
                        settled.terminal,
                        attempt,
                        digest,
                        settled.handle,
                    );
                    self.last_execution = Some(execution.clone());
                    return Ok(execution);
                }
                NetworkStep::Rejected(_, failure) => {
                    return Err(ExecutionFailure::Reducer(failure));
                }
                NetworkStep::Late(_, _, _) | NetworkStep::Duplicate(_, _, _) => {
                    unreachable!("the first delivered observation settles the attempt")
                }
            }
        }
    }
}

fn operation_execution(
    state: NetworkState,
    terminal: NetworkTerminal,
    attempt: AttemptIdentity,
    instruction_digest: String,
    handle: Option<ExecutionHandle>,
) -> OperationExecution {
    OperationExecution {
        ledger_record_count: network_attempts(&state).len(),
        issued_command_count: 1,
        causal_identity: CausalIdentity {
            attempt,
            instruction_digest,
            handle,
        },
        state,
        terminal,
    }
}

pub fn absolute_target(endpoint: &str, path: &str) -> Option<String> {
    if path.starts_with("http://") || path.starts_with("https://") {
        return Some(path.to_owned());
    }
    if path.starts_with('/')
        && (endpoint.starts_with("http://") || endpoint.starts_with("https://"))
    {
        return Some(format!("{}{}", endpoint.trim_end_matches('/'), path));
    }
    None
}

pub fn instruction_digest(instruction: &HttpWireInstruction) -> Result<String, ExecutionFailure> {
    let mut bytes = Vec::new();
    append_field(&mut bytes, instruction.method.as_bytes());
    append_field(&mut bytes, instruction.target.as_bytes());
    for header in &instruction.headers {
        append_field(&mut bytes, header.name.as_bytes());
        append_field(&mut bytes, &header.value);
    }
    append_field(&mut bytes, &instruction.body);
    let digest = Sha256::digest(&bytes).map_err(ExecutionFailure::InstructionDigest)?;
    let mut encoded = String::with_capacity(digest.len() * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded)
}

fn append_field(target: &mut Vec<u8>, value: &[u8]) {
    target.extend_from_slice(&(value.len() as u64).to_be_bytes());
    target.extend_from_slice(value);
}
