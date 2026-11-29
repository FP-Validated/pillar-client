use super::*;
use crate::dvn::{DvnGateClient, DvnGateConfig};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use pillar_core::dvn::{
    AuthorizeRequest, Environment, Permit, RegistrySnapshot, SignedEnvelope, PERMIT_SCHEMA,
    REGISTRY_SCHEMA,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;

#[derive(Clone, Copy)]
enum Reply {
    Deny,
    BadSignature,
    Expired,
    RequestMismatch,
    Allow,
    GateError,
}
#[derive(Clone)]
struct GateFixture {
    reply: Arc<Mutex<Reply>>,
    registry: SignedEnvelope,
    registrations: Arc<Mutex<Vec<Value>>>,
    subjects: Arc<Mutex<Vec<pillar_core::dvn::Subject>>>,
    metrics: Arc<tokio::sync::Mutex<pillar_metrics::PillarMetrics>>,
}
pub(super) fn sign_payload(payload: &impl serde::Serialize, domain: &str) -> SignedEnvelope {
    let payload = serde_json::to_vec(payload).unwrap();
    let mut signed = domain.as_bytes().to_vec();
    signed.push(0);
    signed.extend_from_slice(&payload);
    SignedEnvelope {
        sha256: pillar_core::dvn::sha256_hex(&payload),
        payload: STANDARD.encode(payload),
        signature: STANDARD.encode(SigningKey::from_bytes(&[9; 32]).sign(&signed).to_bytes()),
        key_id: "http-test".into(),
    }
}
async fn registration(State(state): State<GateFixture>, Json(body): Json<Value>) -> StatusCode {
    state.registrations.lock().unwrap().push(body);
    StatusCode::OK
}
async fn registry(State(state): State<GateFixture>) -> Json<SignedEnvelope> {
    Json(state.registry)
}
async fn authorize(State(state): State<GateFixture>, raw: Bytes) -> Response {
    let request: AuthorizeRequest = serde_json::from_slice(&raw).unwrap();
    state.subjects.lock().unwrap().push(request.subject.clone());
    let reply = *state.reply.lock().unwrap();
    if matches!(reply, Reply::GateError) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if matches!(reply, Reply::Deny) {
        return Json(json!({"decision":"deny", "reason":"paused"})).into_response();
    }
    let now = pillar_core::dvn::now_ms().unwrap();
    let mut permit = Permit {
        schema_version: PERMIT_SCHEMA.into(),
        decision_id: "http-test-decision".into(),
        environment: request.subject.environment,
        workload_id: "http-test-workload".into(),
        instance_id: request.instance_id,
        boot_id: request.boot_id,
        request_sha256: pillar_core::dvn::sha256_hex(&raw),
        intent_digest: request.intent_digest,
        policy_revision: 1,
        safety_epoch: 1,
        issued_at_ms: now,
        expires_at_ms: now + 2_000,
    };
    if matches!(reply, Reply::Expired) {
        permit.issued_at_ms = now - 2_001;
        permit.expires_at_ms = now - 1;
    }
    if matches!(reply, Reply::RequestMismatch) {
        permit.request_sha256 = "ff".repeat(32);
    }
    let mut envelope = sign_payload(&permit, PERMIT_SCHEMA);
    if matches!(reply, Reply::BadSignature) {
        envelope.signature = STANDARD.encode([0; 64]);
    }
    Json(json!({"decision":"allow", "permit":envelope})).into_response()
}
struct GateServer(tokio::task::JoinHandle<()>);
impl Drop for GateServer {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn gate(reply: Reply) -> (Arc<DvnGateClient>, GateFixture, GateServer) {
    gate_with(reply, vec![]).await
}
async fn gate_with(
    reply: Reply,
    asset_bindings: Vec<pillar_core::dvn::AssetBinding>,
) -> (Arc<DvnGateClient>, GateFixture, GateServer) {
    let (state, server, vars) = serve_gate(reply, asset_bindings).await;
    let chains = vec![
        "ethereum".to_string(),
        "bsc".to_string(),
        "solana".to_string(),
    ];
    let providers = ProviderSnapshotHandle::new(IndexMap::new(), chains);
    let client = DvnGateClient::connect(
        DvnGateConfig::from_env(&vars).unwrap(),
        providers,
        Some(state.metrics.clone()),
    )
    .await
    .unwrap();
    assert!(client.ready().await);
    {
        let registrations = state.registrations.lock().unwrap();
        assert_eq!(registrations.len(), 2);
        assert_eq!(registrations[0]["registryRevision"], 0);
        assert_eq!(registrations[0]["registryDigest"], "");
        assert_eq!(registrations[1]["registryRevision"], 1);
        assert_eq!(registrations[1]["registryDigest"], state.registry.sha256);
    }
    (client, state, server)
}

/// A Gate serving the registry and answering authorizations as `reply` says, and the settings
/// that point a client at it.
async fn serve_gate(
    reply: Reply,
    asset_bindings: Vec<pillar_core::dvn::AssetBinding>,
) -> (GateFixture, GateServer, HashMap<String, String>) {
    let snapshot = RegistrySnapshot {
        schema_version: REGISTRY_SCHEMA.into(),
        environment: Environment::Mainnet,
        revision: 1,
        chains: vec![
            pillar_core::dvn::ChainBinding {
                eid: 30101,
                name: "ethereum".into(),
                address_format: "evm".into(),
            },
            pillar_core::dvn::ChainBinding {
                eid: 30102,
                name: "bsc".into(),
                address_format: "evm".into(),
            },
            pillar_core::dvn::ChainBinding {
                eid: 30168,
                name: "solana".into(),
                address_format: "solana".into(),
            },
        ],
        asset_bindings,
    };
    let state = GateFixture {
        reply: Arc::new(Mutex::new(reply)),
        registry: sign_payload(&snapshot, REGISTRY_SCHEMA),
        registrations: Arc::new(Mutex::new(vec![])),
        subjects: Arc::new(Mutex::new(vec![])),
        metrics: Arc::new(tokio::sync::Mutex::new(pillar_metrics::PillarMetrics::new())),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/internal/v1/dvn/registry", get(registry))
        .route("/internal/v1/dvn/instances", post(registration))
        .route("/internal/v1/dvn/authorize", post(authorize))
        .with_state(state.clone());
    let server = GateServer(tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    }));
    let vars = HashMap::from([
        ("LAYERZERO_ENVIRONMENT".into(), "mainnet".into()),
        ("PILLAR_DVN_GATE_URL".into(), url),
        ("PILLAR_DVN_GATE_TOKEN".into(), "test-only".into()),
        ("PILLAR_DVN_GATE_KEY_ID".into(), "http-test".into()),
        (
            "PILLAR_DVN_GATE_PUBLIC_KEY".into(),
            STANDARD.encode(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes()),
        ),
        ("PILLAR_DVN_WORKLOAD_ID".into(), "http-test-workload".into()),
        ("PILLAR_DVN_INSTANCE_ID".into(), "http-test-instance".into()),
    ]);
    (state, server, vars)
}

struct PacketResolver(LzSentEvent);
#[async_trait]
impl SentEventResolver for PacketResolver {
    async fn get_lz_sent_event(
        &self,
        _: &str,
        _: &LzMessageId,
    ) -> Result<LzSentEvent, AppCoreError> {
        Ok(self.0.clone())
    }
}
/// A packet resolver that also answers the OFT token-sender question, as the EVM resolver does
/// from a receipt.
struct SenderResolver {
    event: LzSentEvent,
    sender: Option<(String, String)>,
}
#[async_trait]
impl SentEventResolver for SenderResolver {
    async fn get_lz_sent_event(
        &self,
        _: &str,
        _: &LzMessageId,
    ) -> Result<LzSentEvent, AppCoreError> {
        Ok(self.event.clone())
    }
    async fn verified_token_sender(
        &self,
        _: &LzSentEvent,
        _: &pillar_core::dvn::AssetBinding,
    ) -> Result<Option<pillar_core::dvn::TokenSenderEvidence>, AppCoreError> {
        Ok(self.sender.clone().map(|(address, evidence_digest)| {
            pillar_core::dvn::TokenSenderEvidence {
                address,
                evidence_digest,
            }
        }))
    }
}
struct NeverInvokedFactory(Arc<AtomicUsize>);
#[async_trait]
impl RawSignerAdapterFactory for NeverInvokedFactory {
    async fn mnemonic(
        &self,
        _: &str,
        _: ChainType,
        _: &ChainTypeWalletDefinition,
    ) -> Result<Arc<dyn RawSignerAdapter>, SignerError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(SignerError::Message("unexpected key access".into()))
    }
    async fn kms(
        &self,
        _: KmsProvider,
        _: &ChainTypeWalletDefinition,
    ) -> Result<Arc<dyn RawSignerAdapter>, SignerError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(SignerError::Message("unexpected KMS access".into()))
    }
}
struct CountSigner(Arc<AtomicUsize>);
#[async_trait]
impl SignerGetter for CountSigner {
    fn backend_scope(&self, _: &str, _: &str) -> Result<String, AppCoreError> {
        Ok("test".into())
    }
    async fn pillar_sign(
        &self,
        chain: &str,
        wallet: &str,
        data: &str,
        permit: &pillar_core::dvn::SigningAuthorization,
    ) -> Result<Signature, AppCoreError> {
        permit.check(chain, wallet, &self.backend_scope(chain, wallet)?, data)?;
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Signature {
            signature: "test-signature".into(),
            address: "test-address".into(),
        })
    }
}

fn packet(source: &str, read: bool) -> LzSentEvent {
    let destination = if read { source } else { "bsc" };
    let src_eid = if read {
        u32::MAX
    } else if source == "solana" {
        30168
    } else {
        30101
    };
    let dst_eid = if read { 30101 } else { 30102 };
    LzSentEvent {
        lz_message_id: LzMessageId {
            pathway_id: PathwayId {
                src_chain_name: source.into(),
                dst_chain_name: destination.into(),
                extra: IndexMap::from([
                    ("srcEid".into(), json!(src_eid)),
                    ("dstEid".into(), json!(dst_eid)),
                    (
                        "sender".into(),
                        json!(format!("0x{}{}", "00".repeat(12), "11".repeat(20))),
                    ),
                    (
                        "receiver".into(),
                        json!(format!("0x{}{}", "00".repeat(12), "22".repeat(20))),
                    ),
                ]),
            },
            nonce: 7,
            uln_send_version: json!(if read { "ReadV1002" } else { "V302" }),
        },
        message: "0x010203".into(),
        tx_hash: "0xabc".into(),
        source_evidence: None,
        read_block_pins: vec![],
        extra: IndexMap::from([("guid".into(), json!(format!("0x{}", "33".repeat(32))))]),
    }
}
fn http_app(
    policy: Arc<DvnGateClient>,
    event: LzSentEvent,
    signer: Arc<dyn SignerGetter>,
) -> axum::Router {
    let destination = event.lz_message_id.pathway_id.dst_chain_name.clone();
    http_app_with(policy, Arc::new(PacketResolver(event)), destination, signer)
}
fn http_app_with(
    policy: Arc<DvnGateClient>,
    resolver: Arc<dyn SentEventResolver>,
    destination: String,
    signer: Arc<dyn SignerGetter>,
) -> axum::Router {
    signing_router(policy, resolver, destination, signer, false)
}
/// The router an operator exposes to LayerZero: `PILLAR_PUBLIC_SIGN_ROUTES=true` with the bearer
/// requirement left on for every other route.
fn public_http_app(
    policy: Arc<DvnGateClient>,
    event: LzSentEvent,
    signer: Arc<dyn SignerGetter>,
) -> axum::Router {
    let destination = event.lz_message_id.pathway_id.dst_chain_name.clone();
    signing_router(
        policy,
        Arc::new(PacketResolver(event)),
        destination,
        signer,
        true,
    )
}
fn signing_router(
    policy: Arc<DvnGateClient>,
    resolver: Arc<dyn SentEventResolver>,
    destination: String,
    signer: Arc<dyn SignerGetter>,
    public_sign_routes: bool,
) -> axum::Router {
    let app = PillarApp {
        available_chain_names: Arc::new(vec!["ethereum".into(), "bsc".into(), "solana".into()]),
        wallets_by_chain_name: HashMap::from([(
            destination,
            vec![WalletRef {
                wallet_name: "wallet".into(),
            }],
        )]),
        hash_call_data_builders: HashMap::from([
            (
                "V2".into(),
                Arc::new(FixedBuilder) as Arc<dyn HashCallDataBuilder>,
            ),
            (
                "V301".into(),
                Arc::new(FixedBuilder) as Arc<dyn HashCallDataBuilder>,
            ),
            (
                "V302".into(),
                Arc::new(FixedBuilder) as Arc<dyn HashCallDataBuilder>,
            ),
            (
                "ReadV1002".into(),
                Arc::new(FixedBuilder) as Arc<dyn HashCallDataBuilder>,
            ),
        ]),
        sent_event_resolver: resolver,
        validator: Arc::new(NoopValidator),
        signer_getter: signer,
        signing_policy: policy,
        legacy_chain_name_resolver: Arc::new(FixedChainResolver),
        stage_observer: Arc::new(pillar_core::NoopSignStageObserver),
        debug_mode: false,
    };
    // The public router keeps the bearer requirement on, as a deployment does: only the two
    // signing routes are open.
    pillar_api::router(
        CoreApiApp::new(
            app,
            "mainnet".into(),
            BTreeMap::new(),
            ProviderHealthSnapshot::new(),
            json!({}),
        )
        .with_public_sign_routes(public_sign_routes)
        .with_api_auth_enabled(public_sign_routes),
        "test",
    )
}
fn request(event: &LzSentEvent, legacy: bool, read: bool) -> (String, Value) {
    if legacy {
        return (
            "/".into(),
            json!({"srcTxHash":"0xabc", "lzMessageId":{
            "srcChainId":1,"dstChainId":56,"nonce":7,"srcUAAddress":"0x11","dstUAAddress":"0x22"},
            "blockConfirmation":1,"expiration":2000000000,"ulnVersion":event.lz_message_id.uln_send_version,"messageHash":"0xhash"}),
        );
    }
    (
        "/v2/resolve-and-sign".into(),
        json!({"srcTxHash":"0xabc", "lzMessageId":event.lz_message_id,
        "messageHash":"0xhash", "signingContext":if read { json!({"protocolType":"READ","expiration":2000000000,"resolvedTimestampTimeMarkers":[]}) }
            else { json!({"protocolType":"MESSAGE","expiration":2000000000,"blockConfirmation":1}) }}),
    )
}
async fn post_sign(
    router: axum::Router,
    event: &LzSentEvent,
    legacy: bool,
    read: bool,
) -> (StatusCode, Value) {
    let (path, body) = request(event, legacy, read);
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
            .unwrap(),
    )
}

#[tokio::test]
async fn dvn_denial_invalid_signature_expiry_and_request_binding_block_every_kms_backend_before_key_access(
) {
    for reply in [
        Reply::Deny,
        Reply::BadSignature,
        Reply::Expired,
        Reply::RequestMismatch,
    ] {
        let (gate, state, _server) = gate(reply).await;
        for provider in [KmsProvider::Aws, KmsProvider::Gcp, KmsProvider::Azure] {
            for legacy in [false, true] {
                let calls = Arc::new(AtomicUsize::new(0));
                let signer = KmsSignerGetter::new(
                    HashMap::from([("bsc".into(), ChainType::Evm)]),
                    vec![pillar_signer::WalletDefinition {
                        name: "wallet".into(),
                        by_chain_type: HashMap::from([(
                            ChainType::Evm,
                            ChainTypeWalletDefinition {
                                secret_name: "test-key".into(),
                                signer_kind: Some(WalletSignerKind::Kms { provider }),
                            },
                        )]),
                    }],
                    Arc::new(NeverInvokedFactory(calls.clone())),
                    KmsCredentialFlags {
                        gcp_credentials_set: provider == KmsProvider::Gcp,
                        azure_credentials_set: provider == KmsProvider::Azure,
                    },
                )
                .unwrap();
                let event = packet("ethereum", false);
                let (status, body) = post_sign(
                    http_app(gate.clone(), event.clone(), Arc::new(signer)),
                    &event,
                    legacy,
                    false,
                )
                .await;
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(body["statusCode"], 500);
                assert!(body.get("body").is_some());
                assert_eq!(calls.load(Ordering::SeqCst), 0);
            }
        }
        assert_eq!(
            state.subjects.lock().unwrap().len(),
            6,
            "both HTTP routes must reach Gate, not fail earlier"
        );
    }
}

#[tokio::test]
async fn dvn_read_and_non_evm_traffic_use_physical_chain_scope_without_asset_codec() {
    for (source, read, eid) in [("solana", false, 30168), ("ethereum", true, 30101)] {
        let (gate, state, _server) = gate(Reply::Deny).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let event = packet(source, read);
        let (status, _) = post_sign(
            http_app(gate, event.clone(), Arc::new(CountSigner(calls.clone()))),
            &event,
            false,
            read,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let subjects = state.subjects.lock().unwrap();
        assert_eq!(subjects.len(), 1);
        assert_eq!(subjects[0].src_eid, eid);
        assert_eq!(
            subjects[0].src_endpoint_id,
            if read { u32::MAX } else { eid }
        );
        assert_eq!(
            subjects[0].dst_endpoint_id,
            if read { 30101 } else { 30102 }
        );
        assert_eq!(subjects[0].protocol, "layerzero-v2");
        assert_eq!(
            subjects[0].request_kind,
            if read {
                pillar_core::dvn::RequestKind::Read
            } else {
                pillar_core::dvn::RequestKind::Message
            }
        );
        assert_eq!(subjects[0].asset_binding_id, None);
        assert_eq!(subjects[0].token_sender, None);
    }
}

#[tokio::test]
async fn dvn_retries_are_reauthorized_instead_of_replaying_a_cached_allow() {
    let (gate, state, _server) = gate(Reply::Allow).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let event = packet("ethereum", false);
    for _ in 0..2 {
        let (status, body) = post_sign(
            http_app(
                gate.clone(),
                event.clone(),
                Arc::new(CountSigner(calls.clone())),
            ),
            &event,
            false,
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["statusCode"], 200);
    }
    *state.reply.lock().unwrap() = Reply::Deny;
    let (status, _) = post_sign(
        http_app(gate, event.clone(), Arc::new(CountSigner(calls.clone()))),
        &event,
        false,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(state.subjects.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn dvn_local_signer_obeys_the_same_mandatory_gate_as_kms() {
    for reply in [Reply::Deny, Reply::Allow] {
        let (gate, state, _server) = gate(reply).await;
        let signer = LocalMnemonicSignerGetter::new(
            HashMap::from([("bsc".into(), ChainType::Evm)]),
            vec![pillar_signer::WalletDefinition {
                name: "wallet".into(),
                by_chain_type: HashMap::from([(
                    ChainType::Evm,
                    ChainTypeWalletDefinition {
                        secret_name: "test-mnemonic-reference".into(),
                        signer_kind: Some(WalletSignerKind::Mnemonic),
                    },
                )]),
            }],
            HashMap::from([(
                "wallet-EVM".into(),
                SignerLocalMnemonic {
                    mnemonic: zeroize::Zeroizing::new(
                        "test test test test test test test test test test test junk".into(),
                    ),
                    path: "m/44'/60'/0'/0/0".into(),
                },
            )]),
        )
        .unwrap();
        // Runtime startup likewise resolves public identity before serving; this is not signing.
        signer.get_signer_info("bsc", "wallet").await.unwrap();
        let event = packet("ethereum", false);
        let (status, body) = post_sign(
            http_app(gate, event.clone(), Arc::new(signer)),
            &event,
            false,
            false,
        )
        .await;
        assert_eq!(state.subjects.lock().unwrap().len(), 1);
        if matches!(reply, Reply::Deny) {
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert!(body["body"].get("signatures").is_none());
        } else {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                body["body"]["signatures"][0]["address"],
                "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
            );
        }
    }
}

#[test]
fn dvn_intent_scope_resolves_actual_wallet_backend_not_available_credentials() {
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = KmsSignerGetter::new(
        HashMap::from([("bsc".into(), ChainType::Evm)]),
        vec![pillar_signer::WalletDefinition {
            name: "wallet".into(),
            by_chain_type: HashMap::from([(
                ChainType::Evm,
                ChainTypeWalletDefinition {
                    secret_name: "immutable-key-reference".into(),
                    signer_kind: Some(WalletSignerKind::Kms {
                        provider: KmsProvider::Aws,
                    }),
                },
            )]),
        }],
        Arc::new(NeverInvokedFactory(calls.clone())),
        KmsCredentialFlags {
            gcp_credentials_set: true,
            azure_credentials_set: true,
        },
    )
    .unwrap();
    assert_eq!(
        signer.backend_scope("bsc", "wallet").unwrap(),
        "kms_aws:immutable-key-reference"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dvn_source_generations_keep_independent_nonce_spaces_across_http_versions() {
    let (gate, state, _server) = gate(Reply::Deny).await;
    let calls = Arc::new(AtomicUsize::new(0));
    for legacy_http in [false, true] {
        for version in ["V2", "V301", "V302"] {
            let mut event = packet("ethereum", false);
            event.lz_message_id.uln_send_version = json!(version);
            if version != "V302" {
                event
                    .lz_message_id
                    .pathway_id
                    .extra
                    .insert("srcEid".into(), json!(101));
                event
                    .lz_message_id
                    .pathway_id
                    .extra
                    .insert("dstEid".into(), json!(102));
            }
            if version == "V2" {
                event.extra.shift_remove("guid");
            }
            let (status, _) = post_sign(
                http_app(
                    gate.clone(),
                    event.clone(),
                    Arc::new(CountSigner(calls.clone())),
                ),
                &event,
                legacy_http,
                false,
            )
            .await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let subjects = state.subjects.lock().unwrap();
    assert_eq!(
        subjects.len(),
        6,
        "all source generations must reach the Gate"
    );
    let physical_pathway_and_nonce = |subject: &pillar_core::dvn::Subject| {
        (
            subject.environment,
            subject.request_kind,
            subject.src_eid,
            subject.dst_eid,
            subject.src_oapp.clone(),
            subject.dst_oapp.clone(),
            subject.nonce.clone(),
        )
    };
    for (subject, (protocol, src_endpoint_id, dst_endpoint_id)) in subjects.iter().zip([
        ("layerzero-v1", 101, 102),
        ("layerzero-v1", 101, 102),
        ("layerzero-v2", 30101, 30102),
        ("layerzero-v1", 101, 102),
        ("layerzero-v1", 101, 102),
        ("layerzero-v2", 30101, 30102),
    ]) {
        assert_eq!(subject.protocol, protocol);
        assert_eq!(subject.src_endpoint_id, src_endpoint_id);
        assert_eq!(subject.dst_endpoint_id, dst_endpoint_id);
        assert_eq!(
            physical_pathway_and_nonce(subject),
            physical_pathway_and_nonce(&subjects[0])
        );
    }
}

#[tokio::test]
async fn dvn_read_channels_keep_independent_native_endpoint_nonce_spaces() {
    let (gate, state, _server) = gate(Reply::Deny).await;
    let calls = Arc::new(AtomicUsize::new(0));
    for (channel, message) in [(u32::MAX, "0x010203"), (u32::MAX - 1, "0x040506")] {
        let mut event = packet("ethereum", true);
        event.lz_message_id.nonce = 1;
        event
            .lz_message_id
            .pathway_id
            .extra
            .insert("srcEid".into(), json!(channel));
        event.message = message.into();
        let (status, _) = post_sign(
            http_app(
                gate.clone(),
                event.clone(),
                Arc::new(CountSigner(calls.clone())),
            ),
            &event,
            false,
            true,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let subjects = state.subjects.lock().unwrap();
    assert_eq!(
        subjects.len(),
        2,
        "both native READ channels must reach the Gate"
    );
    for subject in subjects.iter() {
        assert_eq!(subject.protocol, "layerzero-v2");
        assert_eq!(subject.request_kind, pillar_core::dvn::RequestKind::Read);
        assert_eq!((subject.src_eid, subject.dst_eid), (30101, 30101));
        assert_eq!(subject.dst_endpoint_id, 30101);
        assert_eq!(subject.nonce, "1");
    }
    assert_eq!(subjects[0].src_endpoint_id, u32::MAX);
    assert_eq!(subjects[1].src_endpoint_id, u32::MAX - 1);
    assert_eq!(subjects[0].src_oapp, subjects[1].src_oapp);
    assert_eq!(subjects[0].dst_oapp, subjects[1].dst_oapp);
    assert_ne!(subjects[0].payload_hash, subjects[1].payload_hash);
}

#[tokio::test]
async fn dvn_uln_v2_receiver_migration_preserves_source_identity_and_payload_hash() {
    use sha3::{Digest, Keccak256};

    let (gate, state, _server) = gate(Reply::Deny).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut source = packet("ethereum", false);
    source.lz_message_id.uln_send_version = json!("V2");
    source
        .lz_message_id
        .pathway_id
        .extra
        .insert("srcEid".into(), json!(101));
    source
        .lz_message_id
        .pathway_id
        .extra
        .insert("dstEid".into(), json!(102));
    source.extra.shift_remove("guid");
    // This is the exact hydration used by both V301 and V302 receiver migrations.
    let hydrated = pillar_core::hydrate_uln_v2_sent_event(&source, None).unwrap();
    assert!(hydrated.extra.contains_key("guid"));
    let mut native_v301 = source.clone();
    native_v301.lz_message_id.uln_send_version = json!("V301");
    native_v301
        .extra
        .insert("guid".into(), json!(format!("0x{}", "33".repeat(32))));
    for event in [&source, &hydrated, &native_v301] {
        let (status, _) = post_sign(
            http_app(
                gate.clone(),
                event.clone(),
                Arc::new(CountSigner(calls.clone())),
            ),
            event,
            false,
            false,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let subjects = state.subjects.lock().unwrap();
    assert_eq!(
        subjects.len(),
        3,
        "original, hydrated and native V301 packets must reach the Gate"
    );
    for subject in &subjects[..2] {
        assert_eq!(subject.protocol, "layerzero-v1");
        assert_eq!((subject.src_eid, subject.dst_eid), (30101, 30102));
        assert_eq!(
            (subject.src_endpoint_id, subject.dst_endpoint_id),
            (101, 102)
        );
        assert_eq!(subject.guid, None);
        assert_eq!(
            subject.payload_hash,
            hex::encode(Keccak256::digest([1, 2, 3]))
        );
    }
    assert_ne!(
        subjects[0].source_evidence_digest,
        subjects[1].source_evidence_digest
    );
    let mut before = subjects[0].clone();
    before
        .source_evidence_digest
        .clone_from(&subjects[1].source_evidence_digest);
    assert_eq!(
        before, subjects[1],
        "only attempt evidence may change after receiver hydration"
    );
    assert_eq!(subjects[2].protocol, "layerzero-v1");
    assert_eq!(subjects[2].guid.as_deref(), Some("33".repeat(32).as_str()));
    let mut native_payload = vec![0x33_u8; 32];
    native_payload.extend_from_slice(&[1, 2, 3]);
    assert_eq!(
        subjects[2].payload_hash,
        hex::encode(Keccak256::digest(&native_payload))
    );
    assert_ne!(subjects[0].payload_hash, subjects[2].payload_hash);
}

/// The asset-binding branch is where token amount, recipient and sender rules get their facts:
/// the OFT message is decoded, the recipient is checked against the destination's native width,
/// and the sender is only ever the receipt-verified one, never inferred.
#[tokio::test]
async fn dvn_oft_binding_sends_the_decoded_amount_recipient_and_only_verified_sender_evidence() {
    let binding = pillar_core::dvn::AssetBinding {
        id: "oft-test".into(),
        asset_id: "usde".into(),
        asset_group: "stable".into(),
        src_eid: 30101,
        dst_eid: 30102,
        src_oapp: format!("0x{}{}", "00".repeat(12), "11".repeat(20)),
        dst_oapp: format!("0x{}{}", "00".repeat(12), "22".repeat(20)),
        codec: pillar_core::dvn::AssetCodec::OftV1,
        shared_decimals: 6,
    };
    let recipient = format!("0x{}{}", "00".repeat(12), "44".repeat(20));
    let sender = format!("0x{}{}", "00".repeat(12), "55".repeat(20));
    let evidence_digest = "ab".repeat(32);
    let mut event = packet("ethereum", false);
    // OFTMsgCodec: sendTo (bytes32) then amountSD (uint64, big endian).
    event.message = format!("0x{}{:016x}", &recipient[2..], 17_u64);
    let (gate, state, _server) = gate_with(Reply::Deny, vec![binding]).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let sign = |event: LzSentEvent, sender: Option<(String, String)>| {
        let router = http_app_with(
            gate.clone(),
            Arc::new(SenderResolver {
                event: event.clone(),
                sender,
            }),
            "bsc".into(),
            Arc::new(CountSigner(calls.clone())),
        );
        async move { post_sign(router, &event, false, false).await.0 }
    };

    for evidence in [None, Some((sender.clone(), evidence_digest.clone()))] {
        assert_eq!(
            sign(event.clone(), evidence).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    {
        let subjects = state.subjects.lock().unwrap();
        assert_eq!(subjects.len(), 2);
        for subject in subjects.iter() {
            assert_eq!(subject.asset_binding_id.as_deref(), Some("oft-test"));
            assert_eq!(subject.token_recipient.as_deref(), Some(recipient.as_str()));
            assert_eq!(subject.amount_shared_units.as_deref(), Some("17"));
        }
        assert_eq!(subjects[0].token_sender, None, "unverified stays unknown");
        assert_eq!(subjects[1].token_sender.as_deref(), Some(sender.as_str()));
        assert_eq!(
            subjects[1].source_evidence_digest,
            pillar_core::dvn::sha256_hex(
                format!(
                    "pillar.dvn-source-evidence/v1\0{}\0{}",
                    subjects[0].source_evidence_digest, evidence_digest
                )
                .as_bytes()
            ),
            "the sender evidence is bound into the source evidence"
        );
    }

    // A packet the binding's codec cannot read is refused before the Gate is asked.
    let mut malformed = event.clone();
    malformed.message = "0x010203".into();
    assert_eq!(
        sign(malformed, None).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(state.subjects.lock().unwrap().len(), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // The two refusals at the Gate and the one before it are told apart by the counter.
    let metrics = state
        .metrics
        .lock()
        .await
        .render_prometheus("mainnet", "test");
    assert!(
        metrics.contains("pillar_dvn_authorizations_total{outcome=\"deny\"} 2\n"),
        "{metrics}"
    );
    assert!(
        metrics.contains("pillar_dvn_authorizations_total{outcome=\"facts\"} 1\n"),
        "{metrics}"
    );
}

/// A refusal is HTTP 500 whatever its cause, but the cause is a different fixed message in the
/// body, a different `pillar_dvn_authorizations_total` outcome and, for failures, a log reason.
/// The body is visible to every caller of a public signing route.
#[tokio::test]
async fn dvn_refusals_name_their_stage_in_the_body_and_are_counted_by_outcome() {
    for (reply, message, outcome) in [
        (Reply::Deny, "DVN signing denied by policy", "deny"),
        (Reply::GateError, "DVN Gate HTTP error 401", "gate_error"),
        (
            Reply::BadSignature,
            "Invalid DVN signature",
            "invalid_permit",
        ),
        (
            Reply::Expired,
            "DVN permit binding, revision or lifetime mismatch",
            "invalid_permit",
        ),
        (
            Reply::RequestMismatch,
            "DVN permit binding, revision or lifetime mismatch",
            "invalid_permit",
        ),
    ] {
        let (gate, state, _server) = gate(reply).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let event = packet("ethereum", false);
        let (status, body) = post_sign(
            http_app(gate, event.clone(), Arc::new(CountSigner(calls.clone()))),
            &event,
            false,
            false,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["statusCode"], 500);
        assert_eq!(body["body"], message, "{outcome}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let metrics = state
            .metrics
            .lock()
            .await
            .render_prometheus("mainnet", "test");
        for known in pillar_metrics::DVN_AUTHORIZATION_OUTCOMES {
            let expected = u8::from(*known == outcome);
            assert!(
                metrics.contains(&format!(
                    "pillar_dvn_authorizations_total{{outcome=\"{known}\"}} {expected}\n"
                )),
                "{outcome} / {known}: {metrics}"
            );
        }
    }

    // And a permitted request is counted as such.
    let (gate, state, _server) = gate(Reply::Allow).await;
    let event = packet("ethereum", false);
    let (status, _) = post_sign(
        http_app(
            gate,
            event.clone(),
            Arc::new(CountSigner(Arc::new(AtomicUsize::new(0)))),
        ),
        &event,
        false,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let metrics = state
        .metrics
        .lock()
        .await
        .render_prometheus("mainnet", "test");
    assert!(
        metrics.contains("pillar_dvn_authorizations_total{outcome=\"allow\"} 1\n"),
        "{metrics}"
    );
}

/// On a public signing route an anonymous caller may learn that Control refused, which is the
/// caller's to act on, but not which internal stage failed: a revoked token, a key mismatch and a
/// Control outage are one message. The counter still tells an operator which it was.
#[tokio::test]
async fn a_public_signing_route_answers_only_policy_denial_apart_from_an_unavailable_gate() {
    for (reply, message, outcome) in [
        (Reply::Deny, "DVN signing denied by policy", "deny"),
        (
            Reply::GateError,
            "DVN authorization unavailable",
            "gate_error",
        ),
        (
            Reply::BadSignature,
            "DVN authorization unavailable",
            "invalid_permit",
        ),
        (
            Reply::Expired,
            "DVN authorization unavailable",
            "invalid_permit",
        ),
        (
            Reply::RequestMismatch,
            "DVN authorization unavailable",
            "invalid_permit",
        ),
    ] {
        for legacy in [false, true] {
            let (gate, state, _server) = gate(reply).await;
            let calls = Arc::new(AtomicUsize::new(0));
            let event = packet("ethereum", false);
            let (status, body) = post_sign(
                public_http_app(gate, event.clone(), Arc::new(CountSigner(calls.clone()))),
                &event,
                legacy,
                false,
            )
            .await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{outcome}");
            assert_eq!(body["statusCode"], 500);
            assert_eq!(body["body"], message, "{outcome} legacy={legacy}");
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let metrics = state
                .metrics
                .lock()
                .await
                .render_prometheus("mainnet", "test");
            assert!(
                metrics.contains(&format!(
                    "pillar_dvn_authorizations_total{{outcome=\"{outcome}\"}} 1\n"
                )),
                "{outcome}: {metrics}"
            );
        }
    }
}

#[derive(Clone)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The Gate's own audit trail is keyed by the decision id, so a signature can only be tied to
/// the decision that allowed it if this process logs the id of the permit it acted on.
#[tokio::test]
async fn a_permitted_signing_logs_the_gate_decision_id() {
    let (gate, _state, _server) = gate(Reply::Allow).await;
    let event = packet("ethereum", false);
    let router = http_app(
        gate,
        event.clone(),
        Arc::new(CountSigner(Arc::new(AtomicUsize::new(0)))),
    );
    // Register the callsite before scoping a subscriber, so a racing first registration on
    // another test thread cannot cache it as disabled for this one.
    post_sign(router.clone(), &event, false, false).await;
    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer = LogBuffer(logs.clone());
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let (status, _) = post_sign(router, &event, false, false).await;
    assert_eq!(status, StatusCode::OK);
    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains("DVN signing permit verified"), "{output}");
    assert!(output.contains("http-test-decision"), "{output}");
}

const ASSEMBLY_PROVIDERS: &str = r#"{"ethereum":{"uris":["https://eth-rpc.example"],"quorum":1},"bsc":{"uris":["https://bsc-rpc.example"],"quorum":1}}"#;

fn assembly_vars(gate_vars: HashMap<String, String>) -> HashMap<String, String> {
    let mut vars = HashMap::from([
        (
            pillar_config::PILLAR_API_AUTH_TOKENS.to_string(),
            "test-token-0123456789abcdef0123456789".to_string(),
        ),
        (SERVER_PORT.to_string(), "3000".to_string()),
        (LZ_PROVIDER_CONFIG_TYPE.to_string(), "LOCAL".to_string()),
        (
            pillar_config::LZ_AVAILABLE_CHAIN_NAMES.to_string(),
            "ethereum,bsc".to_string(),
        ),
        (
            LZ_PROVIDER_CONFIG.to_string(),
            providers_json(ASSEMBLY_PROVIDERS),
        ),
        (
            LZ_QUORUM_STRATEGY_CONFIG.to_string(),
            strategy_json(ASSEMBLY_PROVIDERS),
        ),
        (SIGNER_TYPE.to_string(), "LOCAL_MNEMONIC".to_string()),
        (
            pillar_config::LZ_WALLETS.to_string(),
            config_wallet_json("wallet-a", "EVM", "secret-a"),
        ),
        (
            pillar_config::LZ_WALLET_MNEMONIC_MAPPING.to_string(),
            r#"{"wallet-a-EVM":{"mnemonic":"test test test test test test test test test test test junk","path":"m/44'/60'/0'/0/0"}}"#
                .to_string(),
        ),
    ]);
    vars.extend(gate_vars);
    vars
}

fn assembly_providers() -> ProviderSnapshotHandle {
    ProviderSnapshotHandle::new(
        pillar_config::test_support::provider_configs_from_uris_json(ASSEMBLY_PROVIDERS),
        vec!["ethereum".to_string(), "bsc".to_string()],
    )
}

/// The production assembly: no test policy, so the Gate is the only way to a permit.
async fn assemble(
    vars: HashMap<String, String>,
    providers: ProviderSnapshotHandle,
    metrics: Arc<tokio::sync::Mutex<pillar_metrics::PillarMetrics>>,
    resolver: Arc<dyn SentEventResolver>,
) -> Result<RuntimeServerApp<RecordingTransport>, String> {
    RuntimeServerApp::from_env_map_with_core_dependencies(
        vars,
        RecordingTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(Mutex::new(vec![
                Ok(json!({"result": "0x1"})),
                Ok(json!({"result": "0x38"})),
            ])),
        },
        || 777,
        crate::layerzero_runtime::CantonLedgerAuth::default(),
        RuntimeCoreAppDependencies {
            hash_call_data_builders: HashMap::from([(
                "V302".to_string(),
                Arc::new(FixedBuilder) as Arc<dyn HashCallDataBuilder>,
            )]),
            sent_event_resolver: resolver,
            validator: Arc::new(NoopValidator),
            legacy_chain_name_resolver: Arc::new(FixedChainResolver),
        },
        HashMap::from([
            ("ethereum".to_string(), "EVM".to_string()),
            ("bsc".to_string(), "EVM".to_string()),
        ]),
        RuntimeMode::Production,
        Arc::new(crate::provider_health::ProviderRankTracker::new()),
        None,
        providers,
        metrics,
    )
    .await
}

/// Every other server test builds the app with the test policy, so none of them runs the
/// assembly a deployment runs: connecting to the Gate before serving, signing only on its
/// permits, and keeping it acknowledged while the process lives.
#[tokio::test]
async fn the_production_assembly_signs_only_on_gate_permits_and_keeps_acknowledging_the_roster() {
    let (state, _server, gate_vars) = serve_gate(Reply::Allow, vec![]).await;
    let event = packet("ethereum", false);
    let metrics = Arc::new(tokio::sync::Mutex::new(pillar_metrics::PillarMetrics::new()));
    let providers = assembly_providers();
    let app = assemble(
        assembly_vars(gate_vars),
        providers.clone(),
        metrics.clone(),
        Arc::new(PacketResolver(event.clone())),
    )
    .await
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        state.registrations.lock().unwrap().len(),
        2,
        "registered, then acknowledged the registry, before the app existed"
    );
    let sign =
        || app.sign_request_v2(serde_json::from_value(request(&event, false, false).1).unwrap());

    let response = sign().await.unwrap();
    assert_eq!(
        response.signatures[0].address,
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    );
    assert_eq!(state.subjects.lock().unwrap().len(), 1, "the Gate decided");

    *state.reply.lock().unwrap() = Reply::Deny;
    assert!(sign().await.is_err(), "a denial is not signed");
    assert_eq!(state.subjects.lock().unwrap().len(), 2);
    let rendered = metrics.lock().await.render_prometheus("mainnet", "test");
    for (outcome, count) in [("allow", 1), ("deny", 1)] {
        assert!(
            rendered.contains(&format!(
                "pillar_dvn_authorizations_total{{outcome=\"{outcome}\"}} {count}\n"
            )),
            "{rendered}"
        );
    }
    for task in ["dvn_registry_refresh", "dvn_registry_ack"] {
        assert!(
            rendered.contains(&format!(
                "pillar_background_task_heartbeat_age_seconds{{task=\"{task}\"}} "
            )),
            "{task}: {rendered}"
        );
    }

    // A published roster is acknowledged by the loop the assembly started, not by the test.
    providers.publish(providers.candidate(IndexMap::new()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while state.registrations.lock().unwrap().len() < 3 {
        assert!(
            std::time::Instant::now() < deadline,
            "the new roster was never acknowledged"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        state.registrations.lock().unwrap().last().unwrap()["chains"],
        json!([])
    );
}

#[tokio::test]
async fn the_production_assembly_does_not_start_without_a_complete_and_reachable_gate() {
    let (_state, _server, gate_vars) = serve_gate(Reply::Allow, vec![]).await;
    let event = packet("ethereum", false);
    let start = |vars| {
        assemble(
            vars,
            assembly_providers(),
            Arc::new(tokio::sync::Mutex::new(pillar_metrics::PillarMetrics::new())),
            Arc::new(PacketResolver(event.clone())),
        )
    };
    for name in [
        "PILLAR_DVN_GATE_URL",
        "PILLAR_DVN_GATE_TOKEN",
        "PILLAR_DVN_GATE_KEY_ID",
        "PILLAR_DVN_GATE_PUBLIC_KEY",
        "PILLAR_DVN_WORKLOAD_ID",
        "PILLAR_DVN_INSTANCE_ID",
    ] {
        let mut vars = assembly_vars(gate_vars.clone());
        vars.remove(name);
        let error = start(vars)
            .await
            .err()
            .expect("no Gate setting is optional");
        assert!(error.contains(name), "{name}: {error}");
    }

    // A configured Gate that cannot be reached is no better than none.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", closed.local_addr().unwrap());
    drop(closed);
    let mut vars = assembly_vars(gate_vars);
    vars.insert("PILLAR_DVN_GATE_URL".into(), url);
    let error = start(vars).await.err().expect("an unreachable Gate");
    assert!(
        error.contains("DVN instance registration unavailable (connect)"),
        "{error}"
    );
    assert!(!error.contains("test-only"), "{error}");
}
