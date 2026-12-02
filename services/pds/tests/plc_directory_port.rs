use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use neco_atproto_core::Did;
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{PlcOperationBuilder, VerifiedPlcState};
use neco_atproto_identity::plc_directory::{
    PlcDirectoryTransport, PlcPostRequest, PlcSubmissionObservation,
};
use neco_atproto_pds::api::PdsSigningKey;
use neco_atproto_pds::plc_directory::{PlcDirectoryPort, TransportPlcDirectoryPort};

struct CountingTransport {
    submissions: Arc<AtomicUsize>,
}

impl PlcDirectoryTransport for CountingTransport {
    fn fetch_audit_log(&mut self, _: &str, did: &Did) -> Result<Vec<u8>, IdentityFailure> {
        Err(IdentityFailure::new(
            IdentityFailureKind::Network,
            "test_fetch",
            "test directory",
            did.as_str(),
            "unexpected audit request",
        ))
    }
    fn submit(
        &mut self,
        request: &PlcPostRequest,
    ) -> Result<PlcSubmissionObservation, IdentityFailure> {
        self.submissions.fetch_add(1, Ordering::SeqCst);
        Err(IdentityFailure::new(
            IdentityFailureKind::Network,
            "test_submit",
            request.url(),
            "transport",
            "unexpected transport invocation",
        ))
    }
}

#[test]
fn direct_port_sends_updates_and_rejects_genesis_did_mismatch() {
    let signer = PdsSigningKey::from_bytes([0x42; 32]).expect("signer");
    let builder = || {
        PlcOperationBuilder::new()
            .rotation_key(signer.did_key())
            .verification_method("atproto", signer.did_key())
            .pds_endpoint("https://pds.example")
    };
    let genesis = builder()
        .build_genesis()
        .expect("unsigned genesis")
        .sign_genesis(&signer)
        .expect("signed genesis");
    let state = VerifiedPlcState::from_genesis(&genesis).expect("genesis state");
    let update = builder()
        .build_update(&state)
        .expect("unsigned update")
        .sign_update(&signer, &state)
        .expect("signed update");
    assert!(update.genesis_did().is_none());

    let submissions = Arc::new(AtomicUsize::new(0));
    let endpoint = "https://plc.example";
    let port = TransportPlcDirectoryPort::new(
        endpoint,
        Arc::new(Mutex::new(CountingTransport {
            submissions: submissions.clone(),
        })),
    )
    .expect("directory port");
    let unrelated_did = Did::new("did:web:other.example").expect("unrelated DID");
    let failure = port
        .submit_operation(state.did(), &update)
        .expect_err("transport failure");
    assert_eq!(failure.kind(), IdentityFailureKind::Network);
    assert_eq!(failure.operation(), "test_submit");
    let failure = port
        .submit_operation(&unrelated_did, &genesis)
        .expect_err("genesis DID mismatch");
    assert_eq!(failure.kind(), IdentityFailureKind::Plc);
    assert_eq!(
        failure.condition(),
        "genesis DID differs from requested DID"
    );
    assert_eq!(submissions.load(Ordering::SeqCst), 1);
}
