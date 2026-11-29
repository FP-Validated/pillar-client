use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use pillar_core::dvn::{Permit, PERMIT_SCHEMA};
use std::{future::Future, sync::atomic::AtomicUsize};

tokio::task_local! {
    static TEST_POLICY_SCOPE: ();
}
pub(crate) fn test_policy_enabled() -> bool {
    TEST_POLICY_SCOPE.try_with(|()| ()).is_ok()
}
pub(crate) async fn with_test_policy<F: Future>(future: F) -> F::Output {
    TEST_POLICY_SCOPE.scope((), future).await
}

/// Explicit cfg(test) fixture for pre-existing crypto/provider tests. It still
/// creates a real signed permit; production never accepts this test key.
pub(crate) struct TestSigningPolicy;
#[async_trait]
impl SigningPolicy for TestSigningPolicy {
    async fn authorize(
        &self,
        _: &VerifiedEnvelope<'_>,
        _: &dyn SentEventResolver,
        hash: &str,
        scopes: Vec<SigningScope>,
    ) -> Result<SigningAuthorization, AppCoreError> {
        test_authorization(hash, scopes)
    }
}

pub(crate) fn test_authorization(
    hash: &str,
    scopes: Vec<SigningScope>,
) -> Result<SigningAuthorization, AppCoreError> {
    let request = AuthorizeRequest {
        instance_id: "test-instance".into(),
        boot_id: "test-boot".into(),
        registry_revision: 1,
        subject: Subject {
            environment: Environment::Testnet,
            protocol: "layerzero-v2".into(),
            request_kind: RequestKind::Message,
            src_eid: 40101,
            dst_eid: 40102,
            src_endpoint_id: 40101,
            dst_endpoint_id: 40102,
            src_oapp: format!("0x{}", "00".repeat(32)),
            dst_oapp: format!("0x{}", "00".repeat(32)),
            nonce: "1".into(),
            payload_hash: "00".repeat(32),
            guid: None,
            source_evidence_digest: "00".repeat(32),
            asset_binding_id: None,
            token_sender: None,
            token_recipient: None,
            amount_shared_units: None,
        },
        intent_digest: intent_digest(hash, &scopes)?,
        wallet_names: scopes
            .iter()
            .map(|scope| scope.wallet_name.clone())
            .collect(),
    };
    let raw = serde_json::to_vec(&request).unwrap();
    let now = now_ms()?;
    let permit = Permit {
        schema_version: PERMIT_SCHEMA.into(),
        decision_id: "test-decision".into(),
        environment: Environment::Testnet,
        workload_id: "test-workload".into(),
        instance_id: request.instance_id.clone(),
        boot_id: request.boot_id.clone(),
        request_sha256: sha256_hex(&raw),
        intent_digest: request.intent_digest.clone(),
        policy_revision: 1,
        safety_epoch: 0,
        issued_at_ms: now,
        expires_at_ms: now + 2_000,
    };
    let key = SigningKey::from_bytes(&[9; 32]);
    let payload = serde_json::to_vec(&permit).unwrap();
    let mut signed = b"pillar.dvn-permit/v1\0".to_vec();
    signed.extend_from_slice(&payload);
    let envelope = SignedEnvelope {
        sha256: sha256_hex(&payload),
        payload: STANDARD.encode(payload),
        signature: STANDARD.encode(key.sign(&signed).to_bytes()),
        key_id: "unit-test".into(),
    };
    let verifier = EnvelopeVerifier::new(
        "unit-test".into(),
        &STANDARD.encode(key.verifying_key().as_bytes()),
    )?;
    verifier
        .authorize(
            &envelope,
            &PermitExpectation {
                request: &request,
                raw_request: &raw,
                workload_id: "test-workload",
                minimum_policy_revision: 0,
                minimum_safety_epoch: 0,
            },
            hash,
            scopes,
            now,
        )
        .map(|(authorization, _)| authorization)
}

pub(crate) fn wallet_authorization(
    chain: &str,
    wallet: &str,
    backend: &str,
    hash: &str,
) -> SigningAuthorization {
    test_authorization(
        hash,
        vec![SigningScope {
            chain_name: chain.into(),
            wallet_name: wallet.into(),
            backend: backend.into(),
        }],
    )
    .unwrap()
}

#[test]
fn requires_gate_configuration_and_refuses_credentials_in_urls() {
    assert!(DvnGateConfig::from_env(&HashMap::new()).is_err());
    let mut vars = HashMap::from([
        ("LAYERZERO_ENVIRONMENT".into(), "testnet".into()),
        (
            "PILLAR_DVN_GATE_URL".into(),
            "http://policy.example/".into(),
        ),
        ("PILLAR_DVN_GATE_TOKEN".into(), "secret".into()),
        ("PILLAR_DVN_GATE_KEY_ID".into(), "unit-test".into()),
        (
            "PILLAR_DVN_GATE_PUBLIC_KEY".into(),
            STANDARD.encode(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes()),
        ),
        ("PILLAR_DVN_WORKLOAD_ID".into(), "test-workload".into()),
        ("PILLAR_DVN_INSTANCE_ID".into(), "test-instance".into()),
    ]);
    assert!(DvnGateConfig::from_env(&vars).is_err());
    for url in [
        "https://user:secret@policy.example/",
        "https://policy.example/?token=secret",
        "https://policy.example/prefix",
    ] {
        vars.insert("PILLAR_DVN_GATE_URL".into(), url.into());
        assert!(DvnGateConfig::from_env(&vars).is_err());
    }
    vars.insert(
        "PILLAR_DVN_GATE_URL".into(),
        "https://policy.example/".into(),
    );
    assert!(DvnGateConfig::from_env(&vars).is_ok());
    let ca_file = "PILLAR_DVN_GATE_CA_FILE";
    vars.insert(ca_file.into(), " ".into());
    assert!(DvnGateConfig::from_env(&vars).is_err());
    vars.insert(
        ca_file.into(),
        concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml").into(),
    );
    let gate = DvnGateConfig::from_env(&vars).unwrap();
    assert!(gate.transport().unwrap_err().contains(ca_file));
    vars.insert("PILLAR_DVN_GATE_URL".into(), "http://127.0.0.1/".into());
    assert!(DvnGateConfig::from_env(&vars).is_err());
    vars.remove(ca_file);
    assert!(DvnGateConfig::from_env(&vars).is_ok());
    vars.remove("PILLAR_DVN_GATE_TOKEN");
    assert!(DvnGateConfig::from_env(&vars).is_err());
}

#[test]
fn validates_non_evm_roster_without_an_asset_adapter() {
    let names = [
        "solana", "aptos", "sui", "iotal1", "starknet", "stellar", "initia", "ton", "canton",
        "movement",
    ]
    .map(str::to_string);
    let chains = runtime_bindings(Environment::Mainnet, &names).unwrap();
    let mut registry = RegistrySnapshot {
        schema_version: REGISTRY_SCHEMA.into(),
        environment: Environment::Mainnet,
        revision: 1,
        chains: chains.clone(),
        asset_bindings: vec![],
    };
    let roster = chains
        .iter()
        .map(|chain| InstanceChain {
            eid: chain.eid,
            name: chain.name.clone(),
            capabilities: vec![
                "protocol:layerzero".into(),
                format!("address-format:{}", chain.address_format),
            ],
        })
        .collect::<Vec<_>>();
    assert!(validate_registry(&registry, Environment::Mainnet, &roster).is_ok());
    registry.chains[0].address_format = "evm".into();
    assert!(validate_registry(&registry, Environment::Mainnet, &roster).is_err());
    registry.chains = chains;
    registry.chains.pop();
    assert!(validate_registry(&registry, Environment::Mainnet, &roster).is_err());
}

#[test]
fn decodes_oft_shared_units_without_truncation_or_sender_inference() {
    let mut bytes = vec![0x11; 32];
    bytes.extend_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        decode_oft_v1(&hex::encode(&bytes)).unwrap(),
        (format!("0x{}", "11".repeat(32)), u64::MAX.to_string())
    );
    bytes.push(1);
    assert!(decode_oft_v1(&hex::encode(&bytes)).is_err());
    bytes.resize(72, 0);
    assert_eq!(
        decode_oft_v1(&hex::encode(&bytes)).unwrap().1,
        u64::MAX.to_string()
    );
    assert!(decode_oft_v1("0x0102").is_err());
}

#[test]
fn rejects_noncanonical_registry_addresses_and_duplicate_pathways() {
    let chains =
        runtime_bindings(Environment::Mainnet, &["ethereum".into(), "bsc".into()]).unwrap();
    let mut registry = RegistrySnapshot {
        schema_version: REGISTRY_SCHEMA.into(),
        environment: Environment::Mainnet,
        revision: 1,
        chains,
        asset_bindings: vec![pillar_core::dvn::AssetBinding {
            id: "test-path".into(),
            asset_id: "test-token".into(),
            asset_group: "test-group".into(),
            src_eid: 30101,
            dst_eid: 30102,
            src_oapp: format!("0x{}{}", "00".repeat(12), "11".repeat(20)),
            dst_oapp: format!("0x{}{}", "00".repeat(12), "22".repeat(20)),
            codec: AssetCodec::Opaque,
            shared_decimals: 6,
        }],
    };
    assert!(validate_registry(&registry, Environment::Mainnet, &[]).is_ok());
    registry
        .asset_bindings
        .push(registry.asset_bindings[0].clone());
    registry.asset_bindings[1].id = "other-id".into();
    assert!(validate_registry(&registry, Environment::Mainnet, &[]).is_err());
    registry.asset_bindings.pop();
    registry.asset_bindings[0].src_oapp = format!("0x{}", "11".repeat(32));
    assert!(validate_registry(&registry, Environment::Mainnet, &[]).is_err());
}

#[test]
fn dvn_source_generation_is_preserved_by_receiver_migration() {
    let mut event = pillar_core::LzSentEvent {
        lz_message_id: pillar_core::LzMessageId {
            pathway_id: pillar_core::PathwayId {
                src_chain_name: "ethereum".into(),
                dst_chain_name: "bsc".into(),
                extra: indexmap::IndexMap::from([
                    ("srcEid".into(), serde_json::json!(101)),
                    ("dstEid".into(), serde_json::json!(102)),
                    (
                        "sender".into(),
                        serde_json::json!(format!("0x{}", "11".repeat(20))),
                    ),
                    (
                        "receiver".into(),
                        serde_json::json!(format!("0x{}", "22".repeat(20))),
                    ),
                ]),
            },
            nonce: 7,
            uln_send_version: serde_json::json!("V2"),
        },
        message: "0x010203".into(),
        tx_hash: "0xabc".into(),
        source_evidence: None,
        read_block_pins: vec![],
        extra: indexmap::IndexMap::new(),
    };
    let hydrated = pillar_core::hydrate_uln_v2_sent_event(&event, None).unwrap();
    assert!(hydrated.extra.contains_key("guid"));
    assert_eq!(source_endpoint_protocol(&hydrated).unwrap(), "layerzero-v1");
    for (version, protocol) in [
        ("V2", "layerzero-v1"),
        ("V301", "layerzero-v1"),
        ("V302", "layerzero-v2"),
        ("ReadV1002", "layerzero-v2"),
    ] {
        event.lz_message_id.uln_send_version = serde_json::json!(version);
        assert_eq!(source_endpoint_protocol(&event).unwrap(), protocol);
    }
    for unsupported in ["V1", "V300", "future-version"] {
        event.lz_message_id.uln_send_version = serde_json::json!(unsupported);
        assert!(source_endpoint_protocol(&event).is_err());
    }
}

fn gate_vars(url: &str) -> HashMap<String, String> {
    HashMap::from([
        ("LAYERZERO_ENVIRONMENT".into(), "testnet".into()),
        ("PILLAR_DVN_GATE_URL".into(), url.into()),
        ("PILLAR_DVN_GATE_TOKEN".into(), "secret".into()),
        ("PILLAR_DVN_GATE_KEY_ID".into(), "unit-test".into()),
        (
            "PILLAR_DVN_GATE_PUBLIC_KEY".into(),
            STANDARD.encode(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes()),
        ),
        ("PILLAR_DVN_WORKLOAD_ID".into(), "test-workload".into()),
        ("PILLAR_DVN_INSTANCE_ID".into(), "test-instance".into()),
    ])
}

/// Answers every connection with an empty HTTP 200 and counts the connections.
async fn counting_listener() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = [0_u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut request).await;
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
            });
        }
    });
    (address, hits)
}

/// GA-369: every HTTP path decides proxy use with `is_proxy_exempt_target`. The explicit proxy
/// stands in for the one `HTTP_PROXY` would install, and answers for any target it is asked
/// about, as a hostile one would.
#[tokio::test]
async fn gate_traffic_to_a_local_origin_never_reaches_an_environment_proxy() {
    let (proxy, proxy_hits) = counting_listener().await;
    let (gate, gate_hits) = counting_listener().await;
    let hostile = || {
        reqwest::Client::builder().proxy(reqwest::Proxy::all(format!("http://{proxy}")).unwrap())
    };

    let local =
        DvnGateConfig::from_env(&gate_vars(&format!("http://127.0.0.1:{}/", gate.port()))).unwrap();
    let response = local
        .transport_from(hostile())
        .unwrap()
        .get(local.url.clone())
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    assert_eq!(
        gate_hits.load(Ordering::SeqCst),
        1,
        "the Gate was reached directly"
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "the proxy saw no Gate traffic"
    );

    // Control: any other origin still goes where the operator's proxy settings send it.
    let remote = DvnGateConfig::from_env(&gate_vars("https://gate.example/")).unwrap();
    let _ = remote
        .transport_from(hostile())
        .unwrap()
        .get(remote.url.clone())
        .send()
        .await;
    assert!(proxy_hits.load(Ordering::SeqCst) >= 1, "the proxy is live");
}

/// A throwaway CA certificate (its key was discarded when it was made); only parsed here.
const TEST_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBcDCCARagAwIBAgIUShhGroR6bnv0PW+vBl+VDb//GwYwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwScGlsbGFyLWR2bi10ZXN0LWNhMCAXDTI2MTEyOTE4NDcyMVoY
DzIxMjYxMTA1MTg0NzIxWjAdMRswGQYDVQQDDBJwaWxsYXItZHZuLXRlc3QtY2Ew
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASaSRQ7J1ybrWVqExBoeDL2mkYlhMtS
5Yq1bMprt3Rj7fSHmtF+bRjBt+tDYmoHwgS3nQfCFxFZxdvnR57xC5EuozIwMDAd
BgNVHQ4EFgQUwPnpWUQ96JXU748kyov9espy9sgwDwYDVR0TAQH/BAUwAwEB/zAK
BggqhkjOPQQDAgNIADBFAiBhlK19eE4YUyEHO4hDg3hb8JeWsYQUh8IzBCwSwJK8
8wIhAIgeg6/NgE0Z5K4z7Kdj8iJ5hVnyQDp1fnK3JBUhqpbF
-----END CERTIFICATE-----
";

#[test]
fn accepts_a_pem_ca_bundle_and_refuses_an_empty_or_unreadable_one() {
    let ca_file = "PILLAR_DVN_GATE_CA_FILE";
    let directory = std::env::temp_dir().join(format!("pillar-dvn-ca-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("ca.pem");
    let mut vars = gate_vars("https://policy.example/");
    vars.insert(ca_file.into(), path.to_string_lossy().into_owned());
    for (contents, accepted) in [(TEST_CA, true), ("", false), ("not a certificate\n", false)] {
        std::fs::write(&path, contents).unwrap();
        let config = DvnGateConfig::from_env(&vars).unwrap();
        assert_eq!(config.transport().is_ok(), accepted, "{contents:?}");
    }
    std::fs::remove_file(&path).unwrap();
    let config = DvnGateConfig::from_env(&vars).unwrap();
    assert!(config.transport().unwrap_err().contains(ca_file));
    std::fs::remove_dir(&directory).unwrap();
}

#[test]
fn refuses_a_registry_for_another_environment_schema_or_revision_zero() {
    let chains = runtime_bindings(Environment::Mainnet, &["ethereum".into()]).unwrap();
    let registry = |environment, revision, schema: &str| RegistrySnapshot {
        schema_version: schema.into(),
        environment,
        revision,
        chains: chains.clone(),
        asset_bindings: vec![],
    };
    let check = |registry| validate_registry(&registry, Environment::Mainnet, &[]);
    assert!(check(registry(Environment::Mainnet, 1, REGISTRY_SCHEMA)).is_ok());
    assert!(check(registry(Environment::Testnet, 1, REGISTRY_SCHEMA)).is_err());
    assert!(check(registry(Environment::Mainnet, 0, REGISTRY_SCHEMA)).is_err());
    assert!(check(registry(Environment::Mainnet, 1, "pillar.dvn-registry/v2")).is_err());
}

#[test]
fn trims_the_whitespace_a_mounted_secret_or_file_leaves_on_gate_settings() {
    let mut vars = gate_vars("https://policy.example/");
    for (name, padded) in [
        ("PILLAR_DVN_GATE_TOKEN", "  secret\n"),
        ("PILLAR_DVN_GATE_KEY_ID", "unit-test\n"),
        ("PILLAR_DVN_WORKLOAD_ID", "test-workload\r\n"),
        ("PILLAR_DVN_INSTANCE_ID", " test-instance"),
        ("PILLAR_DVN_GATE_CA_FILE", "/etc/pillar/ca.pem\n"),
    ] {
        vars.insert(name.into(), padded.into());
    }
    let config = DvnGateConfig::from_env(&vars).unwrap();
    assert_eq!(config.token.as_str(), "secret");
    assert_eq!(config.workload_id, "test-workload");
    assert_eq!(config.instance_id, "test-instance");
    assert_eq!(config.ca_file.as_deref(), Some("/etc/pillar/ca.pem"));
    // A newline left in the token is the reason this matters: it is not a valid header value,
    // so every Gate request would fail to build.
    assert!(
        reqwest::header::HeaderValue::from_str(&format!("Bearer {}", config.token.as_str()))
            .is_ok()
    );
    assert!(reqwest::header::HeaderValue::from_str("Bearer secret\n").is_err());
}

/// The Gate roster is derived from `LAYERZERO_AVAILABLE_CHAIN_NAMES`. A name the derivation
/// cannot bind (no EndpointV2 id, two ids, no native address format) fails the whole process at
/// startup, so every chain the catalog can serve must bind.
#[test]
fn every_chain_a_deployment_can_serve_has_a_gate_binding() {
    for environment in [Environment::Mainnet, Environment::Testnet] {
        let names = pillar_config::layerzero_available_chain_names(environment.as_str()).unwrap();
        assert!(!names.is_empty());
        let unbound = names
            .iter()
            .filter(|name| runtime_bindings(environment, std::slice::from_ref(name)).is_err())
            .collect::<Vec<_>>();
        assert!(unbound.is_empty(), "{environment:?}: {unbound:?}");
        let all = runtime_bindings(environment, &names).unwrap();
        assert_eq!(all.len(), names.len());
        let eids = all.iter().map(|chain| chain.eid).collect::<HashSet<_>>();
        assert_eq!(eids.len(), names.len(), "{environment:?}: duplicate eid");
    }
}

#[test]
fn every_authorization_outcome_is_a_label_of_the_counter() {
    let outcomes = [
        Outcome::Allow,
        Outcome::Deny,
        Outcome::NotReady,
        Outcome::Facts,
        Outcome::GateError,
        Outcome::InvalidPermit,
    ];
    assert_eq!(
        outcomes.map(Outcome::as_str).as_slice(),
        pillar_metrics::DVN_AUTHORIZATION_OUTCOMES
    );
}

/// Startup is the first place an operator learns the Gate is wrong, so the error names the stage
/// (a connection that was refused, not a timeout or a rejected token) and still carries neither
/// the address nor the credential.
#[tokio::test]
async fn startup_names_how_the_gate_was_unreachable_without_naming_the_gate_or_the_token() {
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let mut vars = gate_vars(&format!("http://{closed}/"));
    vars.insert("LAYERZERO_ENVIRONMENT".into(), "mainnet".into());
    let providers = ProviderSnapshotHandle::new(indexmap::IndexMap::new(), vec!["ethereum".into()]);
    let error = DvnGateClient::connect(DvnGateConfig::from_env(&vars).unwrap(), providers, None)
        .await
        .err()
        .expect("nothing listens there");
    assert!(
        error.contains("registration unavailable (connect)"),
        "{error}"
    );
    assert!(
        !error.contains("127.0.0.1") && !error.contains("secret"),
        "{error}"
    );
}
