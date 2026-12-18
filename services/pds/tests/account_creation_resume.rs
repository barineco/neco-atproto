// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

#[cfg(feature = "test-fixtures")]
mod resume_tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use neco_atproto_core::{Did, Handle};
    use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
    use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
    use neco_atproto_identity::resolver::{
        IdentityResolver, IdentityTransport, ResolutionEnvironment, ResolutionObservation,
        ResolvingIdentity,
    };
    use neco_atproto_identity::types::SourceKind;
    use neco_atproto_pds::api::PdsSigningKey;
    use neco_atproto_pds::persistent_state::{
        DurableEvent, PendingPlcGenesis, PersistentStateStore, PlcGenesisStage,
    };
    use neco_atproto_pds::plc_directory::PlcDirectoryPort;
    use neco_atproto_pds::signing::FileRepositoryKeyPort;
    use neco_atproto_pds::storage_ports::TABLE_INVITE_CODES;
    use neco_atproto_pds::{PdsApp, PdsBuilder, ADMIN_OAUTH_SCOPE};
    use neco_atproto_xrpc::transport::RawHttpResponse;
    use serde_json::{json, Value};

    fn basic_auth_header(password: &str) -> String {
        format!(
            "Basic {}",
            neco_base64::encode(format!("admin:{password}").as_bytes())
        )
    }

    fn decode_pending_genesis_op(intent: &PendingPlcGenesis) -> SignedPlcOperation {
        use necoherence::exact_json::JsonValue as ExactJsonValue;
        let exact = ExactJsonValue::Obj(vec![
            (
                "type".to_owned(),
                ExactJsonValue::Str("plc_operation".to_owned()),
            ),
            (
                "rotationKeys".to_owned(),
                ExactJsonValue::Arr(vec![ExactJsonValue::Str(intent.rotation_did_key.clone())]),
            ),
            (
                "verificationMethods".to_owned(),
                ExactJsonValue::Obj(vec![(
                    "atproto".to_owned(),
                    ExactJsonValue::Str(intent.repository_did_key.clone()),
                )]),
            ),
            (
                "alsoKnownAs".to_owned(),
                ExactJsonValue::Arr(vec![ExactJsonValue::Str(format!("at://{}", intent.handle))]),
            ),
            (
                "services".to_owned(),
                ExactJsonValue::Obj(vec![(
                    "atproto_pds".to_owned(),
                    ExactJsonValue::Obj(vec![
                        (
                            "type".to_owned(),
                            ExactJsonValue::Str("AtprotoPersonalDataServer".to_owned()),
                        ),
                        (
                            "endpoint".to_owned(),
                            ExactJsonValue::Str(intent.pds_endpoint.clone()),
                        ),
                    ]),
                )]),
            ),
            ("prev".to_owned(), ExactJsonValue::Null),
            (
                "sig".to_owned(),
                ExactJsonValue::Str(intent.signature.clone()),
            ),
        ]);
        SignedPlcOperation::decode_genesis(exact, "test").expect("decode signed genesis")
    }

    fn copy_dir(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).expect("mkdir");
        for entry in fs::read_dir(src).expect("readdir") {
            let entry = entry.expect("entry");
            let target = dst.join(entry.file_name());
            if entry.file_type().expect("ft").is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).expect("copy");
            }
        }
    }

    #[derive(Clone)]
    struct FileBackedPlcDirectory {
        dir: PathBuf,
    }

    impl FileBackedPlcDirectory {
        fn new(dir: PathBuf) -> Self {
            Self { dir }
        }

        fn ops_path(&self) -> PathBuf {
            self.dir.join("test-plc-ops.json")
        }

        fn count_path(&self) -> PathBuf {
            self.dir.join("test-plc-submit-count.txt")
        }

        fn load_ops(&self) -> BTreeMap<String, Vec<SignedPlcOperation>> {
            match fs::read(self.ops_path()) {
                Ok(bytes) => {
                    let map: BTreeMap<String, Vec<Value>> =
                        serde_json::from_slice(&bytes).expect("decode ops");
                    let mut out = BTreeMap::new();
                    for (did, items) in map {
                        let mut list = Vec::new();
                        let mut state: Option<VerifiedPlcState> = None;
                        for v in items {
                            let s = serde_json::to_string(&v).expect("stringify op");
                            let exact = necoherence::semantic_codegen_runtime::decode_json(&s)
                                .expect("exact");
                            let op = match state.as_ref() {
                                None => SignedPlcOperation::decode_genesis(exact, "file-plc"),
                                Some(prev) => {
                                    SignedPlcOperation::decode_update(exact, prev, "file-plc")
                                }
                            }
                            .expect("decode signed op");
                            state = Some(match state {
                                None => VerifiedPlcState::from_genesis(&op).expect("genesis"),
                                Some(prev) => prev.apply(&op).expect("apply"),
                            });
                            list.push(op);
                        }
                        out.insert(did, list);
                    }
                    out
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
                Err(err) => panic!("read ops: {err}"),
            }
        }

        fn save_ops(&self, all: &BTreeMap<String, Vec<SignedPlcOperation>>) {
            let mut map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            for (did, ops) in all {
                let mut list = Vec::new();
                for op in ops {
                    let s = necoherence::semantic_codegen_runtime::encode_json(op.raw())
                        .expect("encode op");
                    list.push(serde_json::from_str(&s).expect("serde op"));
                }
                map.insert(did.clone(), list);
            }
            fs::write(self.ops_path(), serde_json::to_vec(&map).expect("json")).expect("write ops");
        }

        fn submission_count(&self) -> usize {
            match fs::read_to_string(self.count_path()) {
                Ok(text) => text.trim().parse::<usize>().expect("parse plc count"),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
                Err(err) => panic!("read plc count: {err}"),
            }
        }
    }

    impl PlcDirectoryPort for FileBackedPlcDirectory {
        fn submit_operation(
            &self,
            did: &Did,
            operation: &SignedPlcOperation,
        ) -> Result<String, IdentityFailure> {
            let next_count = self.submission_count() + 1;
            fs::write(self.count_path(), next_count.to_string()).expect("write plc count");
            let mut all = self.load_ops();
            let list = all.entry(did.as_str().to_owned()).or_default();
            let mut state: Option<VerifiedPlcState> = None;
            for op in list.iter() {
                state = Some(match state {
                    None => VerifiedPlcState::from_genesis(op)?,
                    Some(prev) => prev.apply(op)?,
                });
            }
            let updated = match state {
                None => VerifiedPlcState::from_genesis(operation)?,
                Some(prev) => prev.apply(operation)?,
            };
            list.push(operation.clone());
            self.save_ops(&all);
            Ok(updated.cid().as_str().to_owned())
        }

        fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
            let all = self.load_ops();
            let list = all.get(did.as_str()).ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::DidNotFound,
                    "current_state",
                    did.as_str(),
                    "file-plc",
                    "DID not found",
                )
            })?;
            let mut state: Option<VerifiedPlcState> = None;
            for op in list {
                state = Some(match state {
                    None => VerifiedPlcState::from_genesis(op)?,
                    Some(prev) => prev.apply(op)?,
                });
            }
            state.ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::DidNotFound,
                    "current_state",
                    did.as_str(),
                    "file-plc",
                    "DID empty",
                )
            })
        }

        fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
            let all = self.load_ops();
            Ok(all
                .get(did.as_str())
                .map(|ops| ops.iter().map(|op| op.cid().as_str().to_owned()).collect())
                .unwrap_or_default())
        }
    }

    impl IdentityTransport for FileBackedPlcDirectory {
        fn resolve_handle(
            &mut self,
            handle: &Handle,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            Err(IdentityFailure::new(
                IdentityFailureKind::HandleNotFound,
                "resolve_handle",
                handle.as_str(),
                "file-plc",
                "handle unused",
            ))
        }

        fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
            let state = self.current_state(did)?;
            let doc = state.document()?;
            let bytes = necoherence::semantic_codegen_runtime::encode_json(doc.raw())
                .expect("encode doc")
                .into_bytes();
            Ok(ResolutionObservation::new(
                "resolve_did",
                "file-plc",
                bytes,
                SourceKind::Plc,
            ))
        }
    }

    #[derive(Clone)]
    enum AuditBehavior {
        PresentCid(String),
        NotFound404,
        Error,
    }

    #[derive(Clone)]
    enum SubmitBehavior {
        Accept,
        PermanentHttpError(u16),
        TransientNetworkError,
    }

    #[derive(Clone)]
    struct ScriptedPlcDirectory {
        audit_sequence: Arc<Mutex<Vec<AuditBehavior>>>,
        submit_behavior: SubmitBehavior,
        states: Arc<Mutex<BTreeMap<String, VerifiedPlcState>>>,
        submissions: Arc<AtomicUsize>,
    }

    impl ScriptedPlcDirectory {
        fn new(audit_sequence: Vec<AuditBehavior>, submit_behavior: SubmitBehavior) -> Self {
            Self {
                audit_sequence: Arc::new(Mutex::new(audit_sequence)),
                submit_behavior,
                states: Arc::new(Mutex::new(BTreeMap::new())),
                submissions: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn submission_count(&self) -> usize {
            self.submissions.load(Ordering::SeqCst)
        }
    }

    impl PlcDirectoryPort for ScriptedPlcDirectory {
        fn submit_operation(
            &self,
            did: &Did,
            operation: &SignedPlcOperation,
        ) -> Result<String, IdentityFailure> {
            self.submissions.fetch_add(1, Ordering::SeqCst);
            match self.submit_behavior {
                SubmitBehavior::Accept => {
                    let mut guard = self.states.lock().expect("plc lock");
                    let state = match guard.get(did.as_str()) {
                        None => VerifiedPlcState::from_genesis(operation)?,
                        Some(prev) => prev.apply(operation)?,
                    };
                    let cid = state.cid().as_str().to_owned();
                    guard.insert(did.as_str().to_owned(), state);
                    Ok(cid)
                }
                SubmitBehavior::PermanentHttpError(status) => Err(IdentityFailure::new(
                    IdentityFailureKind::DirectoryRejected,
                    "verify_plc_receipt",
                    "https://plc.example",
                    "status",
                    "directory response is not 2xx",
                )
                .with_http(RawHttpResponse {
                    status: u64::from(status).into(),
                    headers: Vec::new(),
                    body: b"{\"message\":\"invalid operation\"}".to_vec(),
                })),
                SubmitBehavior::TransientNetworkError => Err(IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "submit_operation",
                    "https://plc.example",
                    "network",
                    "directory unreachable",
                )),
            }
        }

        fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
            self.states
                .lock()
                .expect("plc lock")
                .get(did.as_str())
                .cloned()
                .ok_or_else(|| {
                    IdentityFailure::new(
                        IdentityFailureKind::DidNotFound,
                        "current_state",
                        did.as_str(),
                        "scripted-plc",
                        "DID not found",
                    )
                })
        }

        fn audit_cids(&self, _did: &Did) -> Result<Vec<String>, IdentityFailure> {
            let mut seq = self.audit_sequence.lock().expect("audit lock");
            let next = if seq.is_empty() {
                AuditBehavior::NotFound404
            } else {
                seq.remove(0)
            };
            match next {
                AuditBehavior::PresentCid(cid) => Ok(vec![cid]),
                AuditBehavior::NotFound404 => Ok(Vec::new()),
                AuditBehavior::Error => Err(IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "fetch_audit_log",
                    "https://plc.example",
                    "network",
                    "audit log request failed",
                )),
            }
        }
    }

    impl IdentityTransport for ScriptedPlcDirectory {
        fn resolve_handle(
            &mut self,
            handle: &Handle,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            Err(IdentityFailure::new(
                IdentityFailureKind::HandleNotFound,
                "resolve_handle",
                handle.as_str(),
                "scripted-plc",
                "unused",
            ))
        }

        fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
            let state = self.current_state(did)?;
            let doc = state.document()?;
            let bytes = necoherence::semantic_codegen_runtime::encode_json(doc.raw())
                .expect("encode doc")
                .into_bytes();
            Ok(ResolutionObservation::new(
                "resolve_did",
                "scripted-plc",
                bytes,
                SourceKind::Plc,
            ))
        }
    }

    struct HttpServer {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl Drop for HttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.addr);
            if let Some(handle) = self.join.take() {
                let _ = handle.join();
            }
        }
    }

    fn wait_http_ready(addr: SocketAddr) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(mut stream) = TcpStream::connect(addr) {
                let req =
                    "GET /xrpc/_health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
                if stream.write_all(req.as_bytes()).is_ok() {
                    let mut resp = String::new();
                    if stream.read_to_string(&mut resp).is_ok() && resp.contains("200") {
                        return;
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("HTTP server {addr} did not become ready in time");
    }

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(a) = auth {
            req.push_str(&format!("Authorization: {a}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).expect("write header");
        stream.write_all(body).expect("write body");
        stream.flush().expect("flush");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").expect("http separator");
        let status_line = head.lines().next().expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("parse status");
        (status, resp_body.to_owned())
    }

    fn build_file_app(
        data_dir: &Path,
        plc: Arc<dyn PlcDirectoryPort>,
        resolver: Arc<Mutex<dyn IdentityResolver + Send>>,
    ) -> Result<PdsApp, Box<neco_atproto_pds::PdsError>> {
        PdsBuilder::new(Did::new("did:web:pds.test").expect("server did"))
            .data_dir(data_dir)
            .jwt_secret([0x41; 32])
            .pds_endpoint("https://pds.example")
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x42; 32]).expect("plc key"),
            ))
            .repository_key_port(Arc::new(
                FileRepositoryKeyPort::open(data_dir.join("repository-keys")).expect("key port"),
            ))
            .plc_directory(plc)
            .identity_resolver(resolver)
            .admin_password("admin-pass")
            .invite_code_required(true)
            .enable_firehose()
            .build_file()
            .map_err(Box::new)
    }

    fn start_file_server(
        data_dir: &Path,
        plc: Arc<dyn PlcDirectoryPort>,
        resolver: Arc<Mutex<dyn IdentityResolver + Send>>,
    ) -> HttpServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = build_file_app(data_dir, plc, resolver).expect("build file pds");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let _ = app.serve_listener_until_stopped(
                listener,
                stop_c,
                neco_atproto_pds::stderr_connection_failure_sink(),
            );
        });
        wait_http_ready(addr);
        HttpServer {
            addr,
            stop,
            join: Some(join),
        }
    }

    #[test]
    fn resume_crash_child() {
        let Some(dir_os) = std::env::var_os("PDS_RESUME_DIR") else {
            return;
        };
        let invite_code = std::env::var("PDS_RESUME_INVITE").expect("invite env");
        let dir = PathBuf::from(dir_os);
        let plc = Arc::new(FileBackedPlcDirectory::new(dir.clone()));
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
        ));
        let server = start_file_server(&dir, plc, resolver);
        let body = serde_json::to_vec(&json!({
            "handle": "resume.test",
            "password": "correct horse battery staple",
            "inviteCode": invite_code
        }))
        .expect("json");
        let _ = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &body,
        );
        panic!("child crash point was not triggered");
    }

    fn spawn_crash_child(dir: &Path, invite_code: &str, crash_point: &str) {
        let status = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["--exact", "resume_tests::resume_crash_child", "--nocapture"])
            .env("PDS_RESUME_DIR", dir)
            .env("PDS_RESUME_INVITE", invite_code)
            .env("PDS_ACCOUNT_CRASH_POINT", crash_point)
            .status()
            .expect("spawn child");
        assert!(!status.success(), "child must abort at {crash_point}");
    }

    fn create_dir_with_single_use_invite(plc: &FileBackedPlcDirectory, dir: &Path) -> String {
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.clone(), ResolutionEnvironment::Development),
        ));
        let server = start_file_server(dir, Arc::new(plc.clone()), resolver);
        let admin_auth = basic_auth_header("admin-pass");
        let (st, created) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createInviteCode",
            Some(&admin_auth),
            &serde_json::to_vec(&json!({ "useCount": 1 })).expect("json"),
        );
        assert_eq!(st, 200, "{created}");
        let out: Value = serde_json::from_str(&created).expect("json");
        let code = out["code"].as_str().expect("code").to_owned();
        drop(server);
        code
    }

    fn read_invite_json(store: &PersistentStateStore, code: &str) -> Value {
        let bytes = store
            .metadata()
            .get_kv(TABLE_INVITE_CODES, code)
            .expect("read invite")
            .expect("invite present");
        serde_json::from_slice(&bytes).expect("decode invite")
    }

    fn seed_prepared_intent_dir() -> (tempfile::TempDir, String, String, String) {
        let dir = tempfile::tempdir().expect("prepared seed dir");
        let plc = FileBackedPlcDirectory::new(dir.path().to_path_buf());
        let code = create_dir_with_single_use_invite(&plc, dir.path());
        spawn_crash_child(dir.path(), &code, "PreparedStored");
        assert_eq!(plc.submission_count(), 0);
        let store = PersistentStateStore::open(dir.path()).expect("open seeded store");
        let pending = store.all_pending_plc_geneses().expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].stage, PlcGenesisStage::Prepared);
        let intent = &pending[0];
        let op = decode_pending_genesis_op(intent);
        let op_cid = op.cid().as_str().to_owned();
        let did = intent.did.clone();
        drop(store);
        (dir, code, did, op_cid)
    }

    #[test]
    fn commit_failure_resumes_same_plc_operation_after_restart() {
        let crash_points = [
            "PreparedStored",
            "SubmitPublishedBeforeStage",
            "SubmittedStored",
            "ObservationBeforeStage",
            "ObservedStored",
            "BindBeforeStage",
            "BlocksStored",
            "EventStored",
            "KeyBoundStored",
        ];

        for point in crash_points {
            let dir = tempfile::tempdir().expect("crash dir");
            let plc = FileBackedPlcDirectory::new(dir.path().to_path_buf());
            let code = create_dir_with_single_use_invite(&plc, dir.path());

            spawn_crash_child(dir.path(), &code, point);

            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
                ResolvingIdentity::new(plc.clone(), ResolutionEnvironment::Development),
            ));
            let app = build_file_app(dir.path(), Arc::new(plc.clone()), resolver)
                .expect("restart must resume pending genesis cleanly");
            drop(app);

            assert_eq!(
                plc.submission_count(),
                1,
                "{point}: expected exactly 1 PLC submission"
            );

            let store = PersistentStateStore::open(dir.path()).expect("reopen store");
            let accounts = store.all_accounts().expect("accounts");
            assert_eq!(accounts.len(), 1, "{point}: expected 1 account");
            let account_did = &accounts[0].0;

            assert!(
                store
                    .all_pending_plc_geneses()
                    .expect("pending geneses")
                    .is_empty(),
                "{point}: pending genesis must be removed"
            );

            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["available"], 0, "{point}: available count");
            let uses = invite["uses"].as_array().expect("uses array");
            assert_eq!(uses.len(), 1, "{point}: uses len");
            assert_eq!(uses[0]["state"], "consumed", "{point}: invite state");
            assert_eq!(
                uses[0]["usedBy"],
                account_did.as_str(),
                "{point}: invite usedBy"
            );

            let events = store.all_events().expect("events");
            assert_eq!(events.len(), 4, "{point}: 4 startup account events");
            let cursors: Vec<u64> = events.iter().map(DurableEvent::cursor).collect();
            assert_eq!(cursors, vec![1, 2, 3, 4], "{point}: unique seqs");
            for ev in &events {
                assert!(
                    ev.coverage().repositories().contains(account_did),
                    "{point}: event coverage must belong to committed account"
                );
            }
        }
    }

    #[test]
    fn resume_observes_audit_log_before_resubmitting() {
        let (seed_dir, code, did, op_cid) = seed_prepared_intent_dir();

        {
            let copy = tempfile::tempdir().expect("present copy");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![AuditBehavior::PresentCid(op_cid.clone())],
                SubmitBehavior::Accept,
            ));
            let op_state = {
                let store = PersistentStateStore::open(copy.path()).expect("store");
                let pending = &store.all_pending_plc_geneses().expect("pending")[0];
                decode_pending_genesis_op(pending)
            };
            let state = VerifiedPlcState::from_genesis(&op_state).expect("genesis state");
            scripted
                .states
                .lock()
                .expect("states")
                .insert(did.clone(), state);

            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let app = build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver)
                .expect("present audit log commits with 0 submissions");
            drop(app);
            assert_eq!(scripted.submission_count(), 0);
            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert_eq!(store.all_accounts().expect("accounts").len(), 1);
            assert!(store.all_pending_plc_geneses().expect("pending").is_empty());
        }

        {
            let copy = tempfile::tempdir().expect("404 copy");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![AuditBehavior::NotFound404],
                SubmitBehavior::Accept,
            ));
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let app = build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver)
                .expect("404 audit log submits once and commits");
            drop(app);
            assert_eq!(scripted.submission_count(), 1);
            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert_eq!(store.all_accounts().expect("accounts").len(), 1);
            assert!(store.all_pending_plc_geneses().expect("pending").is_empty());
            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["uses"][0]["state"], "consumed");
        }

        {
            let copy = tempfile::tempdir().expect("error copy");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![AuditBehavior::Error],
                SubmitBehavior::Accept,
            ));
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let err = match build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver) {
                Ok(_) => panic!("audit log error must abort startup"),
                Err(err) => err,
            };
            let msg = err.to_string();
            assert!(msg.contains("resume.test"), "error missing handle: {msg}");
            assert!(msg.contains(&did), "error missing did: {msg}");
            assert!(msg.contains("Prepared"), "error missing stage: {msg}");
            assert_eq!(scripted.submission_count(), 0);
            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert_eq!(store.all_accounts().expect("accounts").len(), 0);
            assert_eq!(store.all_pending_plc_geneses().expect("pending").len(), 1);
            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["available"], 0);
            assert_eq!(invite["uses"][0]["state"], "reserved");
        }
    }

    #[test]
    fn resume_releases_rejected_genesis_and_keeps_transient_intent() {
        let (seed_dir, code, did, _op_cid) = seed_prepared_intent_dir();

        {
            let copy = tempfile::tempdir().expect("permanent copy");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![AuditBehavior::NotFound404, AuditBehavior::NotFound404],
                SubmitBehavior::PermanentHttpError(400),
            ));
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let app = build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver)
                .expect("permanent rejection must not abort startup");
            drop(app);
            assert_eq!(scripted.submission_count(), 1);

            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert!(store.all_accounts().expect("accounts").is_empty());
            assert!(store.all_pending_plc_geneses().expect("pending").is_empty());
            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["available"], 1);
            assert!(invite["uses"].as_array().expect("uses").is_empty());
            let rejections = store.all_plc_genesis_rejections().expect("rejections");
            assert_eq!(rejections.len(), 1);
            assert_eq!(rejections[0].did, did);
            assert_eq!(rejections[0].handle, "resume.test");
            assert_eq!(rejections[0].directory_status, 400);
        }

        {
            let copy = tempfile::tempdir().expect("transient copy");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![AuditBehavior::NotFound404],
                SubmitBehavior::TransientNetworkError,
            ));
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let err = match build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver) {
                Ok(_) => panic!("transient failure must abort startup"),
                Err(err) => err,
            };
            let msg = err.to_string();
            assert!(msg.contains("resume.test"), "{msg}");
            assert!(msg.contains(&did), "{msg}");
            assert!(msg.contains("Prepared"), "{msg}");
            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert_eq!(store.all_pending_plc_geneses().expect("pending").len(), 1);
            assert!(store
                .all_plc_genesis_rejections()
                .expect("rejections")
                .is_empty());
            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["available"], 0);
            assert_eq!(invite["uses"][0]["state"], "reserved");
        }
    }

    #[test]
    fn resume_releases_only_after_second_observation() {
        let (seed_dir, code, did, op_cid) = seed_prepared_intent_dir();

        {
            let copy = tempfile::tempdir().expect("second absent");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![AuditBehavior::NotFound404, AuditBehavior::NotFound404],
                SubmitBehavior::PermanentHttpError(422),
            ));
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let app = build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver)
                .expect("second absent releases cleanly");
            drop(app);
            assert_eq!(scripted.submission_count(), 1);
            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert!(store.all_pending_plc_geneses().expect("pending").is_empty());
            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["available"], 1);
            assert!(invite["uses"].as_array().expect("uses").is_empty());
            let rejections = store.all_plc_genesis_rejections().expect("rejections");
            assert_eq!(rejections.len(), 1);
            assert_eq!(rejections[0].directory_status, 422);
        }

        {
            let copy = tempfile::tempdir().expect("second present");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![
                    AuditBehavior::NotFound404,
                    AuditBehavior::PresentCid(op_cid.clone()),
                ],
                SubmitBehavior::PermanentHttpError(409),
            ));
            let op_state = {
                let store = PersistentStateStore::open(copy.path()).expect("store");
                let pending = &store.all_pending_plc_geneses().expect("pending")[0];
                let op = decode_pending_genesis_op(pending);
                VerifiedPlcState::from_genesis(&op).expect("state")
            };
            scripted
                .states
                .lock()
                .expect("states")
                .insert(did.clone(), op_state);

            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let app = build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver)
                .expect("second audit present must commit");
            drop(app);
            assert_eq!(scripted.submission_count(), 1);
            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert_eq!(store.all_accounts().expect("accounts").len(), 1);
            assert!(store.all_pending_plc_geneses().expect("pending").is_empty());
            assert!(store
                .all_plc_genesis_rejections()
                .expect("rejections")
                .is_empty());
            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["available"], 0);
            assert_eq!(invite["uses"][0]["state"], "consumed");
        }

        {
            let copy = tempfile::tempdir().expect("second error");
            copy_dir(seed_dir.path(), copy.path());
            let scripted = Arc::new(ScriptedPlcDirectory::new(
                vec![AuditBehavior::NotFound404, AuditBehavior::Error],
                SubmitBehavior::PermanentHttpError(400),
            ));
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
                Arc::new(Mutex::new(ResolvingIdentity::new(
                    scripted.as_ref().clone(),
                    ResolutionEnvironment::Development,
                )));
            let err = match build_file_app(copy.path(), Arc::clone(&scripted) as _, resolver) {
                Ok(_) => panic!("second audit error must abort startup"),
                Err(err) => err,
            };
            assert!(err.to_string().contains(&did));
            let store = PersistentStateStore::open(copy.path()).expect("reopen");
            assert_eq!(store.all_pending_plc_geneses().expect("pending").len(), 1);
            assert!(store
                .all_plc_genesis_rejections()
                .expect("rejections")
                .is_empty());
            let invite = read_invite_json(&store, &code);
            assert_eq!(invite["uses"][0]["state"], "reserved");
        }
    }

    #[test]
    fn rejection_record_survives_reopen() {
        let (seed_dir, _code, did, _op_cid) = seed_prepared_intent_dir();
        let scripted = Arc::new(ScriptedPlcDirectory::new(
            vec![AuditBehavior::NotFound404, AuditBehavior::NotFound404],
            SubmitBehavior::PermanentHttpError(400),
        ));
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> =
            Arc::new(Mutex::new(ResolvingIdentity::new(
                scripted.as_ref().clone(),
                ResolutionEnvironment::Development,
            )));
        let server = start_file_server(seed_dir.path(), scripted, resolver);

        let admin_auth = basic_auth_header("admin-pass");
        let (st, stats_body) = http_call(
            server.addr,
            "GET",
            "/xrpc/neco.pds.admin.getServerStats",
            Some(&admin_auth),
            &[],
        );
        assert_eq!(st, 200, "{stats_body}");
        let stats: Value = serde_json::from_str(&stats_body).expect("stats json");
        assert!(stats.get("plcGenesisRejections").is_none());
        assert!(stats.get("rejections").is_none());
        let (st_unlisted, _) = http_call(
            server.addr,
            "GET",
            "/xrpc/neco.pds.admin.listPlcGenesisRejections",
            Some(&admin_auth),
            &[],
        );
        assert_eq!(st_unlisted, 404);
        assert_eq!(ADMIN_OAUTH_SCOPE, "neco:pds.admin");
        drop(server);

        let reopened = PersistentStateStore::open(seed_dir.path()).expect("reopen store");
        let rejections = reopened
            .all_plc_genesis_rejections()
            .expect("read rejections after reopen");
        assert_eq!(rejections.len(), 1);
        assert_eq!(rejections[0].did, did);
        assert_eq!(rejections[0].handle, "resume.test");
        assert_eq!(rejections[0].directory_status, 400);
        assert!(!rejections[0].observed_at.is_empty());
        neco_atproto_core::Datetime::new(&rejections[0].observed_at)
            .expect("observed_at must be valid RFC3339 datetime");
    }
}
