use super::*;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use pillar_core::{
    audit::{AttemptIntent, AuditWorkers, EvidenceKind, SigningAuditStore, ValidatedIntent},
    dvn::{
        intent_digest, now_ms, sha256_hex, AuthorizeRequest, EnvelopeVerifier, Environment, Permit,
        PermitExpectation, RequestKind, SignedEnvelope, SigningAuthorization, SigningScope,
        Subject, PERMIT_SCHEMA,
    },
    AppCoreError, Signature,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

struct Store {
    begun: AtomicUsize,
    kinds: Mutex<Vec<EvidenceKind>>,
}

#[async_trait]
impl SigningAuditStore for Store {
    async fn begin(&self, _: &AttemptIntent) -> Result<i64, String> {
        Ok((self.begun.fetch_add(1, Ordering::SeqCst) + 1) as i64)
    }
    async fn record(&self, _: i64, kind: EvidenceKind, _: Option<&str>) -> Result<(), String> {
        self.kinds.lock().unwrap().push(kind);
        Ok(())
    }
    async fn healthy(&self) -> bool {
        true
    }
}

/// A real, verified permit whose lifetime is one millisecond, so by the time a call that queued
/// behind a slow KMS reaches its backend the lease has run out.
fn short_lived_authorization() -> SigningAuthorization {
    let scopes = vec![SigningScope {
        chain_name: "ethereum".into(),
        wallet_name: "wallet".into(),
        backend: "test".into(),
    }];
    let hash = format!("0x{}", "03".repeat(32));
    let request = AuthorizeRequest {
        instance_id: "instance".into(),
        boot_id: "boot".into(),
        registry_revision: 1,
        subject: Subject {
            environment: Environment::Mainnet,
            protocol: "layerzero-v2".into(),
            request_kind: RequestKind::Message,
            src_eid: 30101,
            dst_eid: 30102,
            src_endpoint_id: 30101,
            dst_endpoint_id: 30102,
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
        intent_digest: intent_digest(&hash, &scopes).unwrap(),
        wallet_names: vec!["wallet".into()],
    };
    let raw = serde_json::to_vec(&request).unwrap();
    let now = now_ms().unwrap();
    let permit = Permit {
        schema_version: PERMIT_SCHEMA.into(),
        decision_id: "decision".into(),
        environment: Environment::Mainnet,
        workload_id: "workload".into(),
        instance_id: request.instance_id.clone(),
        boot_id: request.boot_id.clone(),
        request_sha256: sha256_hex(&raw),
        intent_digest: request.intent_digest.clone(),
        policy_revision: 1,
        safety_epoch: 0,
        issued_at_ms: now,
        expires_at_ms: now + 1,
    };
    let key = SigningKey::from_bytes(&[9; 32]);
    let payload = serde_json::to_vec(&permit).unwrap();
    let mut signed = format!("{PERMIT_SCHEMA}\0").into_bytes();
    signed.extend_from_slice(&payload);
    let envelope = SignedEnvelope {
        sha256: sha256_hex(&payload),
        payload: STANDARD.encode(&payload),
        signature: STANDARD.encode(key.sign(&signed).to_bytes()),
        key_id: "unit-test".into(),
    };
    EnvelopeVerifier::new(
        "unit-test".into(),
        &STANDARD.encode(key.verifying_key().as_bytes()),
    )
    .unwrap()
    .authorize(
        &envelope,
        &PermitExpectation {
            request: &request,
            raw_request: &raw,
            workload_id: "workload",
            minimum_policy_revision: 0,
            minimum_safety_epoch: 0,
        },
        &hash,
        scopes,
        now,
    )
    .unwrap()
    .0
}

fn identity() -> EffectiveKey {
    EffectiveKey {
        backend: "AZURE",
        reference: "key".into(),
        version: "7".into(),
        public_key_hash: "ab".repeat(32),
    }
}

/// Runs `effect` as one wallet's signing under a durable audit store and an expired permit, and
/// returns the error text and the number of attempts the store was asked to arm.
async fn refused_under_an_expired_permit<F, Fut>(effect: F) -> (String, usize)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Vec<u8>, SignerError>>,
{
    let authorization = short_lived_authorization();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let store = Arc::new(Store {
        begun: AtomicUsize::new(0),
        kinds: Mutex::new(Vec::new()),
    });
    let intent = ValidatedIntent {
        request_hash: "request".into(),
        validation_hash: "validation".into(),
        source_chain: "ethereum".into(),
        destination_chain: "ethereum".into(),
        expiration: 1,
        provider_generation: 7,
    };
    let result = audit::scope_root(
        Some(store.clone()),
        Some(Arc::new(AuditWorkers::new(1))),
        7,
        audit::scope_intent(
            intent,
            audit::sign_wallet(
                "wallet",
                authorization.scope_effect(async {
                    effect()
                        .await
                        .map(|signature| Signature {
                            signature: hex::encode(signature),
                            address: "synthetic".into(),
                        })
                        .map_err(|error| AppCoreError::Internal(error.to_string()))
                }),
            ),
        ),
    )
    .await;
    (
        result
            .expect_err("an expired permit must not sign")
            .to_string(),
        store.begun.load(Ordering::SeqCst),
    )
}

/// The permit lasts two seconds and a KMS call can queue for as long: a call that reaches its
/// backend after the permit ran out is refused, and it must be refused before the durable store
/// arms an attempt, because an armed attempt is retained as `outcome_unknown` for good and
/// counts against the namespace quota although no backend call was ever made.
#[tokio::test]
async fn an_expired_permit_refuses_before_arming_a_durable_attempt() {
    const EXPIRED: &str = "DVN permit expired before backend invocation";

    let (error, armed) = refused_under_an_expired_permit(|| {
        sign_effect("key", Some(identity()), &[3; 32], "ecdsa", async {
            panic!("the backend must not start")
        })
    })
    .await;
    assert!(error.contains(EXPIRED), "{error}");
    assert_eq!(armed, 0, "sign_effect armed an attempt");

    let (error, armed) = refused_under_an_expired_permit(|| {
        sign_owned_effect("key", Some(identity()), &[3; 32], "ecdsa", async {
            panic!("the backend must not start")
        })
    })
    .await;
    assert!(error.contains(EXPIRED), "{error}");
    assert_eq!(armed, 0, "sign_owned_effect armed an attempt");
}
