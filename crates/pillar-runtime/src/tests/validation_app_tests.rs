use super::*;

#[test]
fn runtime_extra_context_config_builds_from_runtime_config() {
    let runtime_config = RuntimeConfig {
        server_port: 3000,
        provider_config_type: pillar_config::ProviderConfigType::LOCAL,
        environment: Some("mainnet".to_string()),
        available_chain_names: Some(vec!["ethereum".to_string()]),
        debug_mode: false,
        extra_context_request_url: Some("https://policy.example/extra".to_string()),
        extra_context_request_auth_token: Some("secret-token".to_string()),
        extra_context_aws_lambda_name: None,
        image_version: None,
        api_auth_tokens: vec!["test-token-0123456789abcdef0123456789".to_string()],
        api_auth_enabled: true,
        public_sign_routes: false,
        max_connections: 1024,
        shutdown_grace_seconds: 25,
        shutdown_withdrawal: std::time::Duration::from_secs(5),
        execution_limits: pillar_config::ExecutionLimits::default(),
        audit: None,
    };

    assert_eq!(
        RuntimeExtraContextConfig::from_runtime_config(&runtime_config),
        RuntimeExtraContextConfig {
            request_url: Some("https://policy.example/extra".to_string()),
            request_auth_token: Some("secret-token".to_string()),
            aws_lambda_name: None,
        }
    );

    // The token is copied verbatim into the struct, so it is exactly the value
    // a `{:?}` would have printed before the hand-written `Debug`.
    let rendered = format!(
        "{:?}",
        RuntimeExtraContextConfig::from_runtime_config(&runtime_config)
    );
    assert!(
        !rendered.contains("secret-token"),
        "RuntimeExtraContextConfig Debug leaked the bearer token: {rendered}"
    );
    assert!(
        rendered.contains("<redacted>") && rendered.contains("https://policy.example/extra"),
        "Debug must still report token presence and the endpoint: {rendered}"
    );
}

#[tokio::test]
async fn runtime_app_validator_matches_core_checks_and_delegates_external_checks() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let ranges = Arc::new(Mutex::new(Vec::new()));
    let checks = Arc::new(FixedValidationChecks {
        current_timestamp: 160,
        calls: calls.clone(),
        ranges: ranges.clone(),
    });
    let validator = RuntimeAppValidator::with_expiration_bounds(checks, 604800, 30);
    let sent_event = LzSentEvent {
        lz_message_id: LzMessageId {
            pathway_id: PathwayId {
                src_chain_name: "ethereum".to_string(),
                dst_chain_name: "bsc".to_string(),
                extra: IndexMap::new(),
            },
            nonce: 7,
            uln_send_version: Value::from("V302"),
        },
        message: "0x68656c6c6f".to_string(),
        tx_hash: "0xtx".to_string(),
        source_evidence: None,
        read_block_pins: Vec::new(),
        extra: IndexMap::new(),
    };
    let mut request = request_v2();
    request.message_hash =
        "0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8".to_string();

    validator
        .validate_message_hash(&request, &sent_event)
        .await
        .unwrap();
    validator
        .validate_readiness(&sent_event, &request.signing_context)
        .await
        .unwrap();
    validator.validate_expiration("bsc", 604900).await.unwrap();
    validator
        .validate_payload_signed(&sent_event, Some("0xdvn"), "bsc", None)
        .await
        .unwrap();
    validator
        .validate_extra_context(
            &sent_event,
            &SigningContext::Message {
                expiration: 1_700_000_000,
                skip_v_id: None,
                dvn_address: None,
                block_confirmation: 12,
            },
        )
        .await
        .unwrap();

    assert_eq!(
        ranges.lock().unwrap().as_slice(),
        &[ExpirationValidRange {
            min: 100,
            max: 604930
        }]
    );
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[
            "readiness:None".to_string(),
            "timestamp:bsc".to_string(),
            "payload:0xdvn:bsc".to_string(),
            "extra".to_string(),
        ]
    );
}

#[tokio::test]
async fn runtime_app_validator_preserves_ts_error_text_for_expiration_bounds() {
    let validator = RuntimeAppValidator::with_expiration_bounds(
        Arc::new(FixedValidationChecks {
            current_timestamp: 100,
            calls: Arc::new(Mutex::new(Vec::new())),
            ranges: Arc::new(Mutex::new(Vec::new())),
        }),
        604800,
        30,
    );

    let err = validator
        .validate_expiration("bsc", 605000)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "expiration is too far in the future: expiration=605000, maxAllowed=604900"
    );
}

/// GA-366: validation hands the workflow the instant the destination's acceptance window
/// (expiration plus grace) closes, counted from the block time it read.
#[tokio::test]
async fn runtime_app_validator_reports_when_the_acceptance_window_closes() {
    let validator = |current_timestamp| {
        RuntimeAppValidator::with_expiration_bounds(
            Arc::new(FixedValidationChecks {
                current_timestamp,
                calls: Arc::new(Mutex::new(Vec::new())),
                ranges: Arc::new(Mutex::new(Vec::new())),
            }),
            604800,
            30,
        )
    };

    // 100 + 30 - 60 = 70 seconds, and the second that equals the bound, of window left.
    let before = std::time::Instant::now();
    let open = validator(60)
        .validate_expiration("bsc", 100)
        .await
        .unwrap()
        .expect("a window is reported");
    let after = std::time::Instant::now();
    assert!(open >= before + std::time::Duration::from_secs(71));
    assert!(open <= after + std::time::Duration::from_secs(71));

    // A block time equal to the bound is still accepted, and the window is that one second.
    let before = std::time::Instant::now();
    let closing = validator(130)
        .validate_expiration("bsc", 100)
        .await
        .unwrap()
        .expect("a window is reported");
    assert!(closing >= before + std::time::Duration::from_secs(1));
    assert!(closing <= std::time::Instant::now() + std::time::Duration::from_secs(1));
}

/// `FixedValidationChecks` whose block-time read takes `delay`, as a slow provider quorum does.
struct SlowBlockTimestamp {
    inner: FixedValidationChecks,
    delay: std::time::Duration,
}

#[async_trait]
impl RuntimeValidationChecks for SlowBlockTimestamp {
    async fn current_block_timestamp(
        &self,
        dst_chain_name: &str,
        valid_range: ExpirationValidRange,
    ) -> Result<i64, AppCoreError> {
        tokio::time::sleep(self.delay).await;
        self.inner
            .current_block_timestamp(dst_chain_name, valid_range)
            .await
    }
    fn validate_read_preflight(
        &self,
        sent_event: &LzSentEvent,
        signing_context: &SigningContext,
    ) -> Result<(), AppCoreError> {
        self.inner
            .validate_read_preflight(sent_event, signing_context)
    }
    async fn validate_readiness(
        &self,
        sent_event: &LzSentEvent,
        signing_context: &SigningContext,
    ) -> Result<Vec<pillar_core::ReadBlockPin>, AppCoreError> {
        self.inner
            .validate_readiness(sent_event, signing_context)
            .await
    }
    async fn validate_payload_not_signed(
        &self,
        sent_event: &LzSentEvent,
        verifier_address: Option<&str>,
        dst_chain_name: &str,
        effective_receive_version: Option<&str>,
    ) -> Result<Option<u64>, AppCoreError> {
        self.inner
            .validate_payload_not_signed(
                sent_event,
                verifier_address,
                dst_chain_name,
                effective_receive_version,
            )
            .await
    }
    async fn validate_extra_context(
        &self,
        sent_event: &LzSentEvent,
        signing_context: &SigningContext,
    ) -> Result<(), AppCoreError> {
        self.inner
            .validate_extra_context(sent_event, signing_context)
            .await
    }
    async fn uln_receive_version(
        &self,
        lz_message_id: &LzMessageId,
    ) -> Result<String, AppCoreError> {
        self.inner.uln_receive_version(lz_message_id).await
    }
}

/// GA-366: the window is counted from when the block-time read began. The block it returns was
/// the head at some instant inside the read, so time the read itself took is not window left.
#[tokio::test]
async fn the_acceptance_window_is_counted_from_the_start_of_a_slow_block_time_read() {
    let validator = RuntimeAppValidator::with_expiration_bounds(
        Arc::new(SlowBlockTimestamp {
            inner: FixedValidationChecks {
                current_timestamp: 60,
                calls: Arc::new(Mutex::new(Vec::new())),
                ranges: Arc::new(Mutex::new(Vec::new())),
            },
            delay: std::time::Duration::from_millis(500),
        }),
        604800,
        30,
    );

    // 100 + 30 - 60 = 70 seconds and the second that equals the bound, from the read's start.
    let before = std::time::Instant::now();
    let open = validator
        .validate_expiration("bsc", 100)
        .await
        .unwrap()
        .expect("a window is reported");
    assert!(open >= before + std::time::Duration::from_secs(71));
    assert!(
        open <= before + std::time::Duration::from_millis(71_250),
        "the 500 ms the read took must not be added to the window"
    );
}

#[tokio::test]
async fn runtime_app_validator_rejects_expiration_range_overflow_before_rpc() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let validator = RuntimeAppValidator::with_expiration_bounds(
        Arc::new(FixedValidationChecks {
            current_timestamp: 100,
            calls: calls.clone(),
            ranges: Arc::new(Mutex::new(Vec::new())),
        }),
        604800,
        30,
    );

    for expiration in [i64::MIN, i64::MAX] {
        let error = validator
            .validate_expiration("bsc", expiration)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("expiration is outside supported range: expiration={expiration}")
        );
    }
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn runtime_rpc_validation_checks_reads_latest_evm_block_timestamp() {
    let getter = StaticProviderConfig::new(
        indexmap::IndexMap::from([(
            "bsc".to_string(),
            ProviderConfig::with_distinct_entities(
                vec![ProviderUri::UriWithHeaders {
                    uri: "https://bsc-rpc.example".to_string(),
                    headers: HashMap::from([(
                        "authorization".to_string(),
                        "Bearer token".to_string(),
                    )]),
                }],
                1,
            ),
        )]),
        Some(&["bsc".to_string()]),
    )
    .unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let transport = RecordingTransport {
        calls: calls.clone(),
        responses: Arc::new(Mutex::new(vec![Ok(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "timestamp": "0x64"
            }
        }))])),
    };
    let checks = RuntimeRpcValidationChecks::from_getter(
        &ProviderSnapshotHandle::from_getter(&getter),
        transport,
    );

    let timestamp = checks
        .current_block_timestamp("bsc", ExpirationValidRange { min: 90, max: 110 })
        .await
        .unwrap();

    assert_eq!(timestamp, 100);
    let calls = calls.lock().unwrap();
    assert_eq!(calls[0].0, "https://bsc-rpc.example");
    assert_eq!(
        calls[0].1.get("authorization"),
        Some(&"Bearer token".to_string())
    );
    assert_eq!(
        calls[0].2,
        json!({
            "method": "eth_getBlockByNumber",
            "params": ["latest", false],
            "id": 1,
            "jsonrpc": "2.0",
        })
    );
}

#[tokio::test]
async fn runtime_rpc_validation_checks_reads_solana_block_time_via_slot() {
    // Solana has no single-call analog to eth_getBlockByNumber: getSlot then
    // getBlockTime(slot). Regression for the "No block timestamp quorum for
    // chain solana" bug, where this path unconditionally sent an EVM-only
    // eth_getBlockByNumber RPC to every destination chain, including Solana.
    let getter = StaticProviderConfig::new(
        indexmap::IndexMap::from([(
            "solana".to_string(),
            ProviderConfig::with_distinct_entities(
                vec![ProviderUri::Uri("https://solana-rpc.example".to_string())],
                1,
            ),
        )]),
        Some(&["solana".to_string()]),
    )
    .unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let transport = RecordingTransport {
        calls: calls.clone(),
        responses: Arc::new(Mutex::new(vec![
            Ok(json!({ "jsonrpc": "2.0", "id": 1, "result": 350_000_000_u64 })),
            Ok(json!({ "jsonrpc": "2.0", "id": 1, "result": 1_783_984_794_u64 })),
        ])),
    };
    let checks = RuntimeRpcValidationChecks::from_getter(
        &ProviderSnapshotHandle::from_getter(&getter),
        transport,
    );

    let timestamp = checks
        .current_block_timestamp(
            "solana",
            ExpirationValidRange {
                min: 1_783_984_000,
                max: 1_783_985_000,
            },
        )
        .await
        .unwrap();

    assert_eq!(timestamp, 1_783_984_794);
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "https://solana-rpc.example");
    assert_eq!(
        calls[0].2,
        json!({
            "method": "getSlot",
            "params": [{ "commitment": "confirmed" }],
            "id": 1,
            "jsonrpc": "2.0",
        })
    );
    assert_eq!(
        calls[1].2,
        json!({
            "method": "getBlockTime",
            "params": [350_000_000_u64],
            "id": 1,
            "jsonrpc": "2.0",
        })
    );
}

#[tokio::test]
async fn runtime_rpc_validation_checks_normalizes_millisecond_timestamps() {
    let getter = StaticProviderConfig::new(
        indexmap::IndexMap::from([(
            "seismic".to_string(),
            ProviderConfig::with_distinct_entities(
                vec![ProviderUri::Uri("https://seismic-rpc.example".to_string())],
                1,
            ),
        )]),
        Some(&["seismic".to_string()]),
    )
    .unwrap();
    let transport = RecordingTransport {
        calls: Arc::new(Mutex::new(Vec::new())),
        responses: Arc::new(Mutex::new(vec![Ok(json!({
            "result": {
                "timestamp": "0x38e18d128c0"
            }
        }))])),
    };
    let checks = RuntimeRpcValidationChecks::from_getter(
        &ProviderSnapshotHandle::from_getter(&getter),
        transport,
    );

    assert_eq!(
        checks
            .current_block_timestamp(
                "seismic",
                ExpirationValidRange {
                    min: 3_908_836_500,
                    max: 3_908_836_700
                }
            )
            .await
            .unwrap(),
        3_908_836_600
    );
}

#[tokio::test]
async fn runtime_rpc_validation_checks_requires_validity_quorum() {
    let getter = StaticProviderConfig::new(
        indexmap::IndexMap::from([(
            "bsc".to_string(),
            ProviderConfig::with_distinct_entities(
                vec![
                    ProviderUri::Uri("https://bsc-a.example".to_string()),
                    ProviderUri::Uri("https://bsc-b.example".to_string()),
                    ProviderUri::Uri("https://bsc-c.example".to_string()),
                ],
                2,
            ),
        )]),
        Some(&["bsc".to_string()]),
    )
    .unwrap();
    let transport = RecordingTransport {
        calls: Arc::new(Mutex::new(Vec::new())),
        responses: Arc::new(Mutex::new(vec![
            Ok(json!({"result": {"timestamp": "0x64"}})),
            Ok(json!({"result": {"timestamp": "0x65"}})),
            Ok(json!({"result": {"timestamp": "0x3e8"}})),
        ])),
    };
    let checks = RuntimeRpcValidationChecks::from_getter(
        &ProviderSnapshotHandle::from_getter(&getter),
        transport,
    );

    assert_eq!(
        checks
            .current_block_timestamp("bsc", ExpirationValidRange { min: 90, max: 110 })
            .await
            .unwrap(),
        100
    );
}

#[tokio::test]
async fn runtime_rpc_validation_checks_rejects_missing_validity_quorum() {
    let getter = StaticProviderConfig::new(
        indexmap::IndexMap::from([(
            "bsc".to_string(),
            ProviderConfig::with_distinct_entities(
                vec![
                    ProviderUri::Uri("https://bsc-a.example".to_string()),
                    ProviderUri::Uri("https://bsc-b.example".to_string()),
                ],
                2,
            ),
        )]),
        Some(&["bsc".to_string()]),
    )
    .unwrap();
    let transport = RecordingTransport {
        calls: Arc::new(Mutex::new(Vec::new())),
        responses: Arc::new(Mutex::new(vec![
            Ok(json!({"result": {"timestamp": "0x64"}})),
            Ok(json!({"result": {"timestamp": "0x3e8"}})),
        ])),
    };
    let checks = RuntimeRpcValidationChecks::from_getter(
        &ProviderSnapshotHandle::from_getter(&getter),
        transport,
    );

    let err = checks
        .current_block_timestamp("bsc", ExpirationValidRange { min: 90, max: 110 })
        .await
        .unwrap_err();
    assert!(err
        .to_string()
        .starts_with("No block timestamp quorum for chain bsc"));
}
