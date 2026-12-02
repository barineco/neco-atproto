pub mod at_declarations;
pub mod document;
pub mod external;
pub mod failure;
pub mod identity;
pub mod json;
pub mod permission;
pub mod policy;
pub mod signatures;

pub use at_declarations::{
    assemble_adapter, load_product_constraints, AdapterInputs, AtAdapterLibrary, AtBody,
    AtConstraint, AtDeclaredError, AtDefinition, AtEffectClass, AtOperation, AtPermissionSet,
    AtRecord, AtSemanticIssue, AtSemanticStatus, AtSubscription, AtToken, AtUnsupportedAttribute,
    AtValue, OperationKind,
};
pub use document::{
    content_digest, parse_document, parse_documents, AttributeStatus, DefinitionKind, Metadata,
    ParsedDefinition, ParsedDocument, SemanticIssue, SemanticStatus, SourceDocument,
    UnsupportedAttribute,
};
pub use external::{
    apply_external_conditions, decode_external_declarations, sdk_selection_auth_basis,
    validate_origin, AuthBasis, AuthStatus, ExternalConditionKind, ExternalConditionSpec,
    ExternalDeclarations, OperationConditionBinding,
};
pub use failure::{AdapterFailure, Condition, Phase, Result};
pub use json::{parse as parse_json, ExactJson};
pub use permission::{
    authorize_permission, authorize_permission_set, interpret_permission, interpret_permission_in,
    namespace_authority, Audience, Authorization, IncludeContext, InterpretationStatus,
    PermissionDomain, PermissionInterpretation, PermissionReason, PermissionRequest, RepoAction,
    UnderstoodPermission,
};
pub use policy::{
    PolicyEntry, PolicyEvidence, PolicyEvidenceDocument, PolicySource, PolicyTreatment,
    TranslationPolicy,
};
pub use signatures::{
    translate, translate_with_policy, DefinitionTypes, EntrypointCandidate, Translation,
    TypeLocation,
};
