//! The Gate client's registry loop against a Gate whose answers the test controls: rollback and
//! conflict refusal, readiness after a failed or recovered refresh, and the acknowledgement of
//! a newly published provider generation.
use super::dvn_http_tests::sign_payload;
use super::*;
use crate::dvn::{DvnGateClient, DvnGateConfig};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use pillar_core::dvn::{
    ChainBinding, Environment, RegistrySnapshot, SignedEnvelope, REGISTRY_SCHEMA,
};
use std::{
    future::Future,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone)]
enum RegistryReply {
    Registry(SignedEnvelope),
    NoContent,
    Unavailable,
    Oversized,
    OversizedStream,
    Redirect(String),
}

#[derive(Clone)]
struct Fixture {
    reply: Arc<Mutex<RegistryReply>>,
    registrations: Arc<Mutex<Vec<Value>>>,
    after: Arc<Mutex<Vec<String>>>,
}

impl Fixture {
    fn reply_with(&self, reply: RegistryReply) {
        *self.reply.lock().unwrap() = reply;
    }
    fn acknowledged_revisions(&self) -> Vec<u64> {
        self.registrations
            .lock()
            .unwrap()
            .iter()
            .map(|body| body["registryRevision"].as_u64().unwrap())
            .collect()
    }
}

async fn registry(
    State(state): State<Fixture>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    state.after.lock().unwrap().push(query["after"].clone());
    let reply = state.reply.lock().unwrap().clone();
    match reply {
        RegistryReply::Registry(envelope) => Json(envelope).into_response(),
        RegistryReply::NoContent => StatusCode::NO_CONTENT.into_response(),
        RegistryReply::Unavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        RegistryReply::Oversized => {
            vec![b'a'; pillar_core::dvn::MAX_ENVELOPE_BYTES + 1].into_response()
        }
        RegistryReply::OversizedStream => {
            let chunk = || {
                Ok::<_, std::io::Error>(bytes::Bytes::from(vec![
                    b'a';
                    pillar_core::dvn::MAX_ENVELOPE_BYTES
                        / 2
                        + 1
                ]))
            };
            axum::body::Body::from_stream(futures::stream::iter([chunk(), chunk(), chunk()]))
                .into_response()
        }
        RegistryReply::Redirect(location) => (
            StatusCode::TEMPORARY_REDIRECT,
            [(axum::http::header::LOCATION, location)],
        )
            .into_response(),
    }
}

async fn registration(State(state): State<Fixture>, Json(body): Json<Value>) -> StatusCode {
    state.registrations.lock().unwrap().push(body);
    StatusCode::OK
}

struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn snapshot(environment: Environment, revision: u64) -> RegistrySnapshot {
    let chain = |eid, name: &str, address_format: &str| ChainBinding {
        eid,
        name: name.into(),
        address_format: address_format.into(),
    };
    RegistrySnapshot {
        schema_version: REGISTRY_SCHEMA.into(),
        environment,
        revision,
        chains: vec![
            chain(30101, "ethereum", "evm"),
            chain(30102, "bsc", "evm"),
            chain(30168, "solana", "solana"),
        ],
        asset_bindings: vec![],
    }
}

fn envelope(snapshot: &RegistrySnapshot) -> RegistryReply {
    RegistryReply::Registry(sign_payload(snapshot, REGISTRY_SCHEMA))
}

async fn serve(reply: RegistryReply) -> (Fixture, DvnGateConfig, ProviderSnapshotHandle, Server) {
    let fixture = Fixture {
        reply: Arc::new(Mutex::new(reply)),
        registrations: Arc::new(Mutex::new(vec![])),
        after: Arc::new(Mutex::new(vec![])),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/internal/v1/dvn/registry", get(registry))
        .route("/internal/v1/dvn/instances", post(registration))
        .with_state(fixture.clone());
    let server = Server(tokio::spawn(async move {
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
    let chains = vec![
        "ethereum".to_string(),
        "bsc".to_string(),
        "solana".to_string(),
    ];
    let providers = ProviderSnapshotHandle::new(IndexMap::new(), chains);
    (
        fixture,
        DvnGateConfig::from_env(&vars).unwrap(),
        providers,
        server,
    )
}

async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(5);
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn refresh_applies_newer_revisions_and_refuses_rollback_and_conflicts() {
    let (fixture, config, providers, _server) =
        serve(envelope(&snapshot(Environment::Mainnet, 2))).await;
    let gate = DvnGateClient::connect(config, providers, None)
        .await
        .unwrap();

    // No newer registry: the applied one is kept and acknowledged again.
    fixture.reply_with(RegistryReply::NoContent);
    gate.refresh().await.unwrap();
    fixture.reply_with(envelope(&snapshot(Environment::Mainnet, 3)));
    gate.refresh().await.unwrap();

    fixture.reply_with(envelope(&snapshot(Environment::Mainnet, 2)));
    let error = gate.refresh().await.unwrap_err().to_string();
    assert!(
        error.contains("rollback or conflicting revision"),
        "{error}"
    );
    let mut conflicting = snapshot(Environment::Mainnet, 3);
    conflicting.chains.reverse();
    fixture.reply_with(envelope(&conflicting));
    let error = gate.refresh().await.unwrap_err().to_string();
    assert!(
        error.contains("rollback or conflicting revision"),
        "{error}"
    );

    assert_eq!(
        *fixture.after.lock().unwrap(),
        ["0", "2", "2", "3", "3"],
        "each fetch asks for what follows the applied revision"
    );
    assert_eq!(
        fixture.acknowledged_revisions(),
        [0, 2, 2, 3],
        "a refused registry is never acknowledged"
    );
}

#[tokio::test]
async fn a_gate_with_no_registry_or_one_for_another_environment_does_not_start() {
    let (_fixture, config, providers, _server) = serve(RegistryReply::NoContent).await;
    let error = DvnGateClient::connect(config, providers, None)
        .await
        .err()
        .unwrap();
    assert!(error.contains("unconfigured"), "{error}");

    let (_fixture, config, providers, _server) =
        serve(envelope(&snapshot(Environment::Testnet, 1))).await;
    let error = DvnGateClient::connect(config, providers, None)
        .await
        .err()
        .unwrap();
    assert!(error.contains("environment"), "{error}");
}

#[tokio::test]
async fn a_failed_refresh_ends_readiness_at_once_and_the_next_success_restores_it() {
    let (fixture, config, providers, _server) =
        serve(envelope(&snapshot(Environment::Mainnet, 1))).await;
    let gate = DvnGateClient::connect(config, providers, None)
        .await
        .unwrap();
    assert!(gate.ready().await);

    let heartbeats = Arc::new(AtomicUsize::new(0));
    let acknowledgements = Arc::new(AtomicUsize::new(0));
    let worker = {
        let (gate, heartbeats, acknowledgements) =
            (gate.clone(), heartbeats.clone(), acknowledgements.clone());
        tokio::spawn(async move {
            gate.run_refresh(
                Duration::from_millis(30),
                Duration::from_millis(5),
                move || {
                    heartbeats.fetch_add(1, Ordering::SeqCst);
                },
                move || {
                    acknowledgements.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        })
    };

    fixture.reply_with(RegistryReply::Unavailable);
    eventually("readiness to end after a refused refresh", || async {
        !gate.ready().await
    })
    .await;
    let acknowledged = acknowledgements.load(Ordering::SeqCst);
    let attempted = heartbeats.load(Ordering::SeqCst);
    eventually("the loop to keep trying", || async {
        heartbeats.load(Ordering::SeqCst) > attempted + 1
    })
    .await;
    assert_eq!(
        acknowledgements.load(Ordering::SeqCst),
        acknowledged,
        "attempts that fail are not acknowledgements"
    );
    assert!(!gate.ready().await);

    fixture.reply_with(envelope(&snapshot(Environment::Mainnet, 1)));
    eventually("readiness to return", || async { gate.ready().await }).await;
    assert!(acknowledgements.load(Ordering::SeqCst) > acknowledged);
    worker.abort();
}

#[tokio::test]
async fn a_published_provider_generation_is_acknowledged_before_the_period_ends() {
    let (fixture, config, providers, _server) =
        serve(envelope(&snapshot(Environment::Mainnet, 1))).await;
    let gate = DvnGateClient::connect(config, providers.clone(), None)
        .await
        .unwrap();
    assert!(gate.ready().await);
    let acknowledged = fixture.acknowledged_revisions().len();

    // A refresh that changes what serves ends readiness until the roster is acknowledged.
    let published = providers.publish(providers.candidate(IndexMap::new()));
    assert_eq!(published.generation(), 1);
    assert!(!gate.ready().await);

    // The period is an hour: only the generation check can be what ends the wait.
    let worker = {
        let gate = gate.clone();
        tokio::spawn(async move {
            gate.run_refresh(
                Duration::from_secs(3600),
                Duration::from_millis(5),
                || {},
                || {},
            )
            .await;
        })
    };
    eventually("the new generation to be acknowledged", || async {
        gate.ready().await
    })
    .await;
    assert_eq!(fixture.acknowledged_revisions().len(), acknowledged + 1);
    let last = fixture
        .registrations
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(
        last["chains"],
        json!([]),
        "the roster of the new generation"
    );

    // Once acknowledged, nothing more is sent before the period.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fixture.acknowledged_revisions().len(), acknowledged + 1);
    worker.abort();
}

#[tokio::test]
async fn a_gate_answer_over_the_size_limit_or_a_redirect_is_refused() {
    let (fixture, config, providers, _server) =
        serve(envelope(&snapshot(Environment::Mainnet, 1))).await;
    let gate = DvnGateClient::connect(config, providers, None)
        .await
        .unwrap();
    // What the log and the startup error say about a refusal must stay free of the credential
    // and of the Gate's address: those messages are logged with their text.
    let plain = |error: String| {
        assert!(
            !error.contains("test-only") && !error.contains("127.0.0.1"),
            "{error}"
        );
        error
    };

    // Declared by Content-Length, and streamed without one.
    for reply in [RegistryReply::Oversized, RegistryReply::OversizedStream] {
        fixture.reply_with(reply);
        let error = plain(gate.refresh().await.unwrap_err().to_string());
        assert!(error.contains("exceeds size limit"), "{error}");
    }

    // A status says whether the credential was refused or the Control is unwell.
    fixture.reply_with(RegistryReply::Unavailable);
    let error = plain(gate.refresh().await.unwrap_err().to_string());
    assert!(error.contains("DVN Gate HTTP error 503"), "{error}");

    let elsewhere = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("http://{}/redirected", elsewhere.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while elsewhere.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    fixture.reply_with(RegistryReply::Redirect(location));
    let error = plain(gate.refresh().await.unwrap_err().to_string());
    assert!(error.contains("DVN Gate HTTP error 307"), "{error}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the bearer token never followed the redirect"
    );
    assert_eq!(
        fixture.acknowledged_revisions(),
        [0, 1],
        "nothing was applied"
    );
}

/// A request pins the provider generation it started on. The acknowledgement covers what the
/// process serves, so once the serving generation is acknowledged a request that began before
/// the publish must not be refused for being older.
#[tokio::test]
async fn a_request_pinned_to_an_older_generation_is_ready_once_the_serving_one_is_acknowledged() {
    let (_fixture, config, providers, _server) =
        serve(envelope(&snapshot(Environment::Mainnet, 1))).await;
    let gate = DvnGateClient::connect(config, providers.clone(), None)
        .await
        .unwrap();
    let (pinned, is_pinned) = tokio::sync::oneshot::channel::<()>();
    let (proceed, may_proceed) = tokio::sync::oneshot::channel::<()>();
    let in_flight = {
        let (gate, providers) = (gate.clone(), providers.clone());
        tokio::spawn(async move {
            providers
                .pin_for_request(async {
                    pinned.send(()).unwrap();
                    may_proceed.await.unwrap();
                    gate.ready().await
                })
                .await
        })
    };
    is_pinned.await.unwrap();

    providers.publish(providers.candidate(IndexMap::new()));
    assert!(
        !gate.ready().await,
        "the new roster is not acknowledged yet"
    );
    gate.refresh().await.unwrap();
    assert!(gate.ready().await);

    proceed.send(()).unwrap();
    assert!(
        in_flight.await.unwrap(),
        "a request that pinned generation 0 is ready once generation 1 is acknowledged"
    );
}
