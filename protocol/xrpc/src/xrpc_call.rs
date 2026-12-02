use crate::network::{ExecutionFailure, OperationExecution, OperationExecutor};
use necoherence::network_effect::HttpWireInstruction;

pub fn execute_http(
    executor: &mut dyn OperationExecutor,
    operation_id: &str,
    instruction: HttpWireInstruction,
) -> Result<OperationExecution, ExecutionFailure> {
    executor.execute(operation_id, instruction)
}

pub fn execute_xrpc(
    executor: &mut dyn OperationExecutor,
    request: &crate::XrpcRequest,
) -> Result<crate::XrpcResponse, crate::XrpcFailure> {
    use crate::{XrpcFailure, XrpcFailureKind};
    use necoherence::network_effect::NetworkOutcome;
    let endpoint = executor.endpoint().to_owned();
    let instruction = crate::build_wire(&endpoint, request)?;
    let origin = endpoint.trim_end_matches('/').to_owned();
    let execution =
        execute_http(executor, request.operation().as_str(), instruction).map_err(|lower| {
            XrpcFailure::new(
                XrpcFailureKind::Transport,
                request.operation().as_str(),
                &origin,
                "network reducer failure",
            )
            .lower(lower)
            .at("network")
        })?;
    match execution.terminal.outcome {
        NetworkOutcome::Response { response, .. } => {
            crate::decode_response(request.operation(), &origin, response)
        }
        outcome => Err(XrpcFailure::new(
            XrpcFailureKind::Transport,
            request.operation().as_str(),
            &origin,
            "network outcome did not return a response",
        )
        .outcome(outcome)
        .at("network")),
    }
}
