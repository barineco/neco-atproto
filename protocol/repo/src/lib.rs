//! Repo primitives for ATProto.

pub mod blockstore;
pub mod car;
pub mod cid_bridge;
pub mod commit;
pub mod commit_data;
pub mod commit_manager;
pub mod commit_sign;
pub mod commit_verify;
pub mod covering_proof;
pub mod dag_cbor_mst;
pub mod durable;
pub mod error;
pub mod mst;
pub mod mst_diff;
pub mod mst_verify;
pub mod mst_write;
pub mod mutation;
pub mod projector;
pub mod record;
pub mod verify;

pub use car::{
    build_diff_car, build_record_proof_car, export_repo, export_repo_bounded, import_repo,
    import_repo_bounded, import_repo_reader_bounded, inspect_record_proof_car, invert_diff_car,
    verify_record_proof_car, CarArchive, CarBlock, CarDecodeError, CarEncodeError,
    CurrentHeadSnapshot, DiffInversionError, ImportRepoLimits, RecordProofError, RecordProofLimits,
    RecordProofOutcome,
};
pub use cid_bridge::{
    binary_cid_to_core, core_cid_to_binary, decode_cid_tag, decode_optional_cid_tag, CidBridgeError,
};
pub use commit::{CommitReference, CommitReferenceError};
pub use commit_data::{
    CommitData, CommitDecodeError, CommitEncodeError, CommitInitError, UnsignedCommitData,
};
pub use commit_manager::{
    CommitEvent, CommitHook, CommitManager, CompositeCommitHook, CompositeHookFailure, HookFailure,
    HookOutcome, RecordSchemaFailure, RecordSchemaIdentity, RecordSchemaValidator,
    RecordValidationReceipt, RecordValidationStatus, RepoOp, RepoWriteResult,
    RepositoryHeadIdentity, RepositoryPublicationOutcome, SealedCommitIdentity, ValidateMode,
    VerifiedRepositoryMutationCandidate,
};
pub use commit_sign::{
    sign_commit, CommitSignError, CommitSigner, P256CommitSigner, SecpCommitSigner,
    VerifiedUnsignedCommit,
};
pub use commit_verify::{verify_commit_signature, CommitVerifyError, SigningKey};
pub use covering_proof::{get_covering_proof, CoveringProof};
pub use dag_cbor_mst::DagCborMstDecoder;
pub use durable::{write_durably, DurableStep, DurableWriteFailure};
pub use mst_diff::{diff_mst, MstDiffEntry};
pub use mst_verify::{
    verify_mst_integrity, verify_mst_integrity_bounded, MstVerifyBudget, MstVerifyError,
    MstVerifyLimits,
};
pub use mst_write::MstWriter;
pub use mutation::{
    PreparedRepositoryMutation, RecordCas, RepoWrite, RepositoryMutationPublication,
};
pub use projector::{LexiconRecord, Projector};
pub use record::{admit_record, RecordAdmissionCondition, RecordAdmissionError};
pub use record::{RecordLocator, RepositoryPath, RepositoryPathCondition, RepositoryPathError};
pub use verify::{verify_commit_reference, CommitProof, VerifyError};
