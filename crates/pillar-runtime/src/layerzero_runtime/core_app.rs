use super::*;

pub struct RuntimeCoreAppParts {
    pub runtime_config: RuntimeConfig,
    /// Asked per request, so admitting a chain and advertising it agree even
    /// after a provider-config refresh.
    pub available_chain_names: Arc<dyn pillar_core::AvailableChains>,
    pub wallets_by_chain_name: HashMap<String, Vec<WalletRef>>,
    pub signer_getter: Arc<dyn SignerGetter>,
    pub signing_policy: Arc<dyn pillar_core::dvn::SigningPolicy>,
    pub signer_info: BTreeMap<String, Vec<SignerInfo>>,
    pub provider_health: ProviderHealthSnapshot,
    pub provider_health_report: Value,
    pub dependencies: RuntimeCoreAppDependencies,
    pub metrics: Arc<tokio::sync::Mutex<PillarMetrics>>,
}

/// Assembles a signing app from already-built parts.
///
/// The result has no admission control: it reports no execution resources, so serving it
/// through `pillar_api::router_with_shutdown` takes no RPC, signing or KMS permit and
/// `ShutdownSignal::close_budgets` has nothing to close. `RuntimeServerApp` wraps every handler
/// in `RuntimeControls::scope` and is the composition the service runs; an embedder of this
/// function must add equivalent limits before exposing the signing routes. `router_with_shutdown`
/// logs a warning when public signing routes are served this way.
pub fn core_api_app_from_runtime_parts(parts: RuntimeCoreAppParts) -> CoreApiApp {
    // Without these the returned app keeps its fail-closed defaults (no tokens, signing routes
    // protected), which contradicts the configuration it was assembled from.
    let api_auth_tokens = parts.runtime_config.api_auth_tokens.clone();
    let public_sign_routes = parts.runtime_config.public_sign_routes;
    let api_auth_enabled = parts.runtime_config.api_auth_enabled;
    CoreApiApp::with_metrics(
        PillarApp {
            available_chain_names: parts.available_chain_names,
            wallets_by_chain_name: parts.wallets_by_chain_name,
            hash_call_data_builders: parts.dependencies.hash_call_data_builders,
            sent_event_resolver: parts.dependencies.sent_event_resolver,
            validator: parts.dependencies.validator,
            signer_getter: parts.signer_getter,
            signing_policy: parts.signing_policy,
            legacy_chain_name_resolver: parts.dependencies.legacy_chain_name_resolver,
            // The same registry the HTTP surface renders, so a sign request's
            // stage timings reach `/metrics`. A no-op here leaves the
            // documented `pillar_sign_stage_duration_seconds` family rendering
            // its HELP and TYPE lines with no samples under them, forever,
            // which reads to an operator as "no signing happened".
            stage_observer: Arc::new(PillarMetricsStageObserver::new(parts.metrics.clone())),
            debug_mode: parts.runtime_config.debug_mode,
        },
        parts
            .runtime_config
            .environment
            .unwrap_or_else(|| "unknown".to_string()),
        parts.signer_info,
        parts.provider_health,
        parts.provider_health_report,
        parts.metrics,
    )
    .with_auth_tokens(api_auth_tokens)
    .with_public_sign_routes(public_sign_routes)
    .with_api_auth_enabled(api_auth_enabled)
}

pub fn runtime_core_dependencies_from_layerzero_parts<C>(
    parts: RuntimeLayerZeroDependencyParts<C>,
    v_id_by_chain_name: HashMap<String, String>,
) -> RuntimeCoreAppDependencies
where
    C: RuntimeValidationChecks,
{
    let hash_call_data_builders = build_hash_call_data_builders(
        parts.uln_v2_payload_builder,
        parts.uln_v3_payload_builder,
        parts.uln_read_v1_payload_builder,
        parts.read_payload_resolver,
        v_id_by_chain_name,
    );
    RuntimeCoreAppDependencies {
        hash_call_data_builders,
        sent_event_resolver: Arc::new(UlnV2SdkFactoryResolver {
            inner: parts.sent_event_resolver,
        }),
        validator: Arc::new(RuntimeAppValidator::new(parts.validation_checks)),
        legacy_chain_name_resolver: parts.legacy_chain_name_resolver,
    }
}

/// Upstream's legacy V1-sdk factory, which a V2 request reaches before any RPC:
/// an EVM sdk for EVM and TRON sources, an Aptos sdk for APTOS, and a throw for
/// every other chain type (TS 1.2.66: `lz-v1-sdk/src/factory.ts:21-45`).
struct UlnV2SdkFactoryResolver {
    inner: Arc<dyn SentEventResolver>,
}

#[async_trait::async_trait]
impl SentEventResolver for UlnV2SdkFactoryResolver {
    async fn verified_token_sender(
        &self,
        event: &LzSentEvent,
        binding: &pillar_core::dvn::AssetBinding,
    ) -> Result<Option<pillar_core::dvn::TokenSenderEvidence>, AppCoreError> {
        self.inner.verified_token_sender(event, binding).await
    }

    async fn get_lz_sent_event(
        &self,
        src_tx_hash: &str,
        lz_message_id: &pillar_core::LzMessageId,
    ) -> Result<pillar_core::LzSentEvent, AppCoreError> {
        if lz_message_id.uln_send_version == "V2" {
            match pillar_config::static_chain_type_name(&lz_message_id.pathway_id.src_chain_name) {
                Ok("EVM" | "TRON" | "APTOS") | Err(_) => {}
                Ok(chain_type) => {
                    return Err(AppCoreError::Internal(format!(
                        "Unsupported chain type: {chain_type}"
                    )))
                }
            }
        }
        self.inner
            .get_lz_sent_event(src_tx_hash, lz_message_id)
            .await
    }

    async fn refresh_uln_v2_sent_event(
        &self,
        sent_event: &pillar_core::LzSentEvent,
    ) -> Result<Option<pillar_core::UlnV2RefreshedEvent>, AppCoreError> {
        self.inner.refresh_uln_v2_sent_event(sent_event).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pillar_core::dvn::{AssetBinding, AssetCodec, TokenSenderEvidence};

    struct VerifiedSender;

    #[async_trait::async_trait]
    impl SentEventResolver for VerifiedSender {
        async fn get_lz_sent_event(
            &self,
            _: &str,
            _: &pillar_core::LzMessageId,
        ) -> Result<pillar_core::LzSentEvent, AppCoreError> {
            Err(AppCoreError::Internal("not used".into()))
        }
        async fn verified_token_sender(
            &self,
            _: &LzSentEvent,
            _: &AssetBinding,
        ) -> Result<Option<TokenSenderEvidence>, AppCoreError> {
            Ok(Some(TokenSenderEvidence {
                address: "0xsender".into(),
                evidence_digest: "digest".into(),
            }))
        }
    }

    /// `SentEventResolver::verified_token_sender` defaults to `Ok(None)`, which reads as "sender
    /// unknown". A wrapper that forgets to forward it turns every verified sender into an unknown
    /// one with no error, so the wrapper the service runs is held to forwarding it.
    #[tokio::test]
    async fn the_service_resolver_wrapper_forwards_the_verified_token_sender() {
        let wrapper = UlnV2SdkFactoryResolver {
            inner: Arc::new(VerifiedSender),
        };
        let event = pillar_core::LzSentEvent {
            lz_message_id: pillar_core::LzMessageId {
                pathway_id: pillar_core::PathwayId {
                    src_chain_name: "ethereum".into(),
                    dst_chain_name: "bsc".into(),
                    extra: IndexMap::new(),
                },
                nonce: 1,
                uln_send_version: Value::from("V302"),
            },
            message: "0x".into(),
            tx_hash: "0xabc".into(),
            source_evidence: None,
            read_block_pins: vec![],
            extra: IndexMap::new(),
        };
        let binding = AssetBinding {
            id: "oft".into(),
            asset_id: "token".into(),
            asset_group: "group".into(),
            src_eid: 30101,
            dst_eid: 30102,
            src_oapp: format!("0x{}", "11".repeat(32)),
            dst_oapp: format!("0x{}", "22".repeat(32)),
            codec: AssetCodec::OftV1,
            shared_decimals: 6,
        };
        let sender = wrapper
            .verified_token_sender(&event, &binding)
            .await
            .unwrap()
            .expect("the inner resolver verified a sender");
        assert_eq!(sender.address, "0xsender");
    }
}
