use super::*;
use std::{
    future::Future,
    sync::{LazyLock, Mutex, Weak},
    time::Duration,
};

mod projection;
mod read_http;
mod tls;

const MAX_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_TON_ACCOUNT_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
// Canton has no query for one packet or one sender, so a scan or a ledger update is read whole.
const MAX_CANTON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PAGINATED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
// Non-TON responses: ~60x the largest recorded one (Solana 2,150), ~3,000 EVM logs.
const MAX_JSON_PARSE_NODES: usize = 128 * 1024;
// A 512-transaction TON trace (the preflight node cap) costs ~443k within the wire limit.
const MAX_TON_JSON_PARSE_NODES: usize = 512 * 1024;
const MAX_JSON_STRING_BYTES: usize = MAX_JSON_RESPONSE_BYTES;
const MAX_JSON_NESTING: usize = 512;
const MAX_CONCURRENT_JSON_PARSERS: usize = 4;
pub(crate) const PARSER_ENTITY_SLOTS: usize = 2;
const PROVIDER_BODY_IDLE: Duration = Duration::from_secs(5);
const MAX_WAITING_JSON_PARSERS: usize = 8;
const JSON_PARSER_OVERLOADED: &str = "Provider JSON parser capacity exhausted";
const JSON_PARSER_CLOSED: &str = "Provider JSON parser is draining";
const JSON_PARSER_UNKNOWN_LANE: &str = "Provider JSON parser lane is not configured";
static JSON_PARSE_WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static JSON_PARSE_SLOTS: LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_JSON_PARSERS)));
// READ target bodies arrive in bursts of up to 16 calls per command; parsed apart, they
// cannot hold the slots a request's own source and destination reads need.
static READ_JSON_PARSE_SLOTS: LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_JSON_PARSERS)));
#[derive(Clone, Debug)]
pub enum RpcError {
    Admission(pillar_core::execution::BudgetError),
    Remote(String),
    Configuration(&'static str),
    Unavailable,
}
impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Admission(error) => error.fmt(f),
            Self::Remote(error) => f.write_str(error),
            Self::Configuration(error) => f.write_str(error),
            Self::Unavailable => f.write_str("provider response unavailable"),
        }
    }
}
impl From<RpcError> for AppCoreError {
    fn from(error: RpcError) -> Self {
        match error {
            RpcError::Admission(error) => Self::Admission(error),
            RpcError::Remote(error) => Self::Internal(error),
            RpcError::Configuration(error) => Self::Internal(error.into()),
            RpcError::Unavailable => Self::Internal("provider response unavailable".into()),
        }
    }
}
impl From<AppCoreError> for RpcError {
    fn from(error: AppCoreError) -> Self {
        match error {
            AppCoreError::Admission(error) => Self::Admission(error),
            AppCoreError::Internal(error)
            | AppCoreError::Policy { message: error, .. }
            | AppCoreError::BadRequest(error)
            | AppCoreError::UnresolvableCommand(error) => Self::Remote(error),
        }
    }
}
pub(crate) fn provider_response<T, E: Into<RpcError>>(
    result: Result<T, E>,
) -> Result<Option<T>, RpcError> {
    match result.map_err(Into::into) {
        Ok(value) => Ok(Some(value)),
        Err(RpcError::Remote(_) | RpcError::Unavailable) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The Aptos REST lookups for which a structured 404 is source evidence.
#[derive(Clone, Copy, Debug)]
pub enum AptosLookup {
    TransactionByHash,
    TransactionByVersion(u64),
    BlockByVersion(u64),
}

impl AptosLookup {
    fn absence_code(self, headers: &reqwest::header::HeaderMap) -> Option<&'static str> {
        let (version, code) = match self {
            Self::TransactionByHash => return Some("transaction_not_found"),
            Self::TransactionByVersion(version) => (version, "transaction_not_found"),
            Self::BlockByVersion(version) => (version, "block_not_found"),
        };
        let parse = |value: &reqwest::header::HeaderValue| value.to_str().ok()?.parse::<u64>().ok();
        let tip = headers.get("x-aptos-ledger-version").and_then(parse)?;
        let within_history = headers
            .get("x-aptos-ledger-oldest-version")
            .is_none_or(|value| parse(value).is_some_and(|oldest| oldest <= version));
        (tip >= version && within_history).then_some(code)
    }
}

#[async_trait]
pub trait JsonRpcTransport: Clone + Send + Sync + 'static {
    async fn post_json(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: Value,
    ) -> Result<Value, String>;

    async fn get_json(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<Value, String>;

    /// `None` denotes a lookup-specific, structured absence, not a failed RPC.
    async fn get_aptos_lookup(
        &self,
        url: String,
        headers: HashMap<String, String>,
        _lookup: AptosLookup,
    ) -> Result<Option<Value>, String> {
        self.get_json(url, headers).await.map(Some)
    }

    async fn get_aptos_lookup_scoped(
        &self,
        url: String,
        headers: HashMap<String, String>,
        lookup: AptosLookup,
    ) -> Result<Option<Value>, RpcError> {
        let target = rpc_target_for_call()?;
        limited_rpc(&target, self.get_aptos_lookup(url, headers, lookup)).await
    }

    /// TON v3 traces may exceed serde_json's default nesting limit. This opt-in
    /// path is deliberately separate so every other provider keeps its normal parser.
    async fn get_ton_json(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<Value, String> {
        self.get_json(url, headers).await
    }

    /// The HTTP status and body text, whatever the status and whether or not the body is
    /// JSON. Fakes that only answer JSON get a 200 carrying that JSON.
    async fn post_text(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: Value,
    ) -> Result<(u16, String), String> {
        self.post_json(url, headers, body)
            .await
            .map(|value| (200, value.to_string()))
    }

    async fn get_text(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<(u16, String), String> {
        self.get_json(url, headers)
            .await
            .map(|value| (200, value.to_string()))
    }

    /// A form-encoded POST, for the Canton OAuth2 token request. Transports that do not
    /// implement it refuse, so no token request can succeed by accident.
    async fn post_form(
        &self,
        url: String,
        _headers: HashMap<String, String>,
        _body: String,
    ) -> Result<(u16, String), String> {
        Err(format!(
            "form POST is not supported by this transport: {url}"
        ))
    }
    async fn post_form_scoped(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: String,
    ) -> Result<(u16, String), RpcError> {
        let target = rpc_target_for_call()?;
        limited_rpc(&target, self.post_form(url, headers, body)).await
    }

    async fn post_json_on(
        &self,
        chain: &str,
        url: String,
        headers: HashMap<String, String>,
        body: Value,
    ) -> Result<Value, RpcError> {
        limited_rpc(chain, self.post_json(url, headers, body)).await
    }
    async fn get_json_on(
        &self,
        chain: &str,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<Value, RpcError> {
        limited_rpc(chain, self.get_json(url, headers)).await
    }
    async fn get_ton_json_scoped(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<Value, RpcError> {
        let target = rpc_target_for_call()?;
        limited_rpc(&target, self.get_ton_json(url, headers)).await
    }
    async fn post_json_scoped(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: Value,
    ) -> Result<Value, RpcError> {
        let target = rpc_target_for_call()?;
        let (url, headers) = match target.as_ref() {
            "ton" if body.get("jsonrpc").is_some() => {
                let (_, url, headers) =
                    ton_v2_provider_uri_parts(&ProviderUri::UriWithHeaders { uri: url, headers });
                (url, headers)
            }
            "tron" if body.get("jsonrpc").is_some() => {
                tron_json_rpc_provider_uri_parts(&ProviderUri::UriWithHeaders { uri: url, headers })
            }
            _ => (url, headers),
        };
        if target.as_ref() == "iotal1"
            && body.get("method").and_then(Value::as_str) == Some("iotax_queryEvents")
        {
            let mut page_body = body.clone();
            let mut cursor = Value::Null;
            let mut events = Vec::new();
            let mut response_bytes = 0usize;
            let mut structural_units = 0usize;
            let mut page_size = 50;
            for page in 0..1030 {
                page_body["params"][1] = cursor.clone();
                page_body["params"][2] = Value::from(page_size);
                page_body["params"][3] = Value::Bool(false);
                let mut response = match limited_rpc(
                    &target,
                    self.post_json(url.clone(), headers.clone(), page_body.clone()),
                )
                .await
                {
                    Ok(response) => response,
                    Err(error) if page_size > 1 && is_response_size_refusal(&error) => {
                        page_size /= 2;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                response_bytes = accumulate_paginated_response_bytes(response_bytes, &response)
                    .ok_or_else(|| {
                        RpcError::Remote("IOTA transaction exceeds 16 MiB response limit".into())
                    })?;
                if let Some(error) = response.get("error") {
                    return Err(RpcError::Remote(error.to_string()));
                }
                let Some(items) = response
                    .pointer_mut("/result/data")
                    .and_then(Value::as_array_mut)
                else {
                    return Ok(response);
                };
                if let Some(expected) = body
                    .pointer("/params/0/Transaction")
                    .and_then(Value::as_str)
                {
                    if items.iter().any(|item| {
                        item.pointer("/id/txDigest").and_then(Value::as_str) != Some(expected)
                    }) {
                        return Err(RpcError::Remote("IOTA transaction digest mismatch".into()));
                    }
                }
                structural_units = accumulate_paginated_structural_cost(structural_units, items)
                    .ok_or_else(|| {
                        RpcError::Remote(format!(
                            "IOTA transaction events exceed {MAX_JSON_PARSE_NODES} structural parse-cost units"
                        ))
                    })?;
                events.append(items);
                if events.len() > 1024 {
                    return Err(RpcError::Remote(
                        "IOTA transaction exceeds 1024 events".into(),
                    ));
                }
                let Some(has_next) = response
                    .pointer("/result/hasNextPage")
                    .and_then(Value::as_bool)
                else {
                    return Err(RpcError::Unavailable);
                };
                if !has_next {
                    let mut complete = response;
                    complete["result"]["data"] = Value::Array(events);
                    complete["result"]["hasNextPage"] = Value::Bool(false);
                    return Ok(complete);
                }
                if page == 1029 || events.len() == 1024 {
                    return Err(RpcError::Remote(
                        "IOTA transaction exceeds 1024 events".into(),
                    ));
                }
                cursor = response
                    .pointer("/result/nextCursor")
                    .cloned()
                    .filter(|value| !value.is_null())
                    .ok_or(RpcError::Unavailable)?;
            }
            // Page-size retries use iterations without advancing, so the budget can run out here.
            return Err(RpcError::Remote(
                "IOTA transaction exceeds 1024 events".into(),
            ));
        }
        if target.as_ref() == "sui" {
            if body.get("query").and_then(Value::as_str).is_some()
                && body.get("variables").is_some_and(Value::is_object)
            {
                return limited_rpc(&target, self.post_json(url, headers, body)).await;
            }
            let (method, mut query) =
                super::sui_graphql::request(&body, None).ok_or(RpcError::Unavailable)?;
            let expected_digest = matches!(
                method.as_str(),
                "suix_queryEvents" | "sui_getTransactionBlock"
            )
            .then(|| {
                body.pointer("/params/0/Transaction")
                    .or_else(|| body.pointer("/params/0"))
                    .and_then(Value::as_str)
            })
            .flatten();
            if method == "suix_queryEvents" {
                let mut nodes = Vec::new();
                let mut after: Option<String> = None;
                let mut response_bytes = 0usize;
                let mut structural_units = 0usize;
                for page in 0..21 {
                    let (_, page_query) = super::sui_graphql::request(&body, after.as_deref())
                        .ok_or(RpcError::Unavailable)?;
                    query = page_query;
                    let mut response = limited_rpc(
                        &target,
                        self.post_json(url.clone(), headers.clone(), query.clone()),
                    )
                    .await?;
                    let Some(total_bytes) =
                        accumulate_paginated_response_bytes(response_bytes, &response)
                    else {
                        return Ok(super::sui_graphql::response(
                            &method,
                            json!({"errors":[{"message":"Sui transaction exceeds 16 MiB response limit"}]}),
                        ));
                    };
                    response_bytes = total_bytes;
                    if response.get("error").is_some() || response.get("errors").is_some() {
                        return Ok(super::sui_graphql::response(&method, response));
                    }
                    if let Some(expected) = expected_digest {
                        if response
                            .pointer("/data/transaction/digest")
                            .and_then(Value::as_str)
                            != Some(expected)
                        {
                            return Ok(super::sui_graphql::response(
                                &method,
                                json!({"errors":[{"message":"Sui GraphQL transaction digest mismatch"}]}),
                            ));
                        }
                    }
                    let Some(page_nodes) = response
                        .pointer_mut("/data/transaction/effects/events/nodes")
                        .and_then(Value::as_array_mut)
                    else {
                        return Ok(super::sui_graphql::response(&method, response));
                    };
                    let Some(units) =
                        accumulate_paginated_structural_cost(structural_units, page_nodes)
                    else {
                        return Ok(super::sui_graphql::response(
                            &method,
                            json!({"errors":[{"message":format!("Sui transaction events exceed {MAX_JSON_PARSE_NODES} structural parse-cost units")}]}),
                        ));
                    };
                    structural_units = units;
                    nodes.append(page_nodes);
                    if nodes.len() > 1024 {
                        return Ok(super::sui_graphql::response(
                            &method,
                            json!({"errors":[{"message":"Sui transaction exceeds 1024 events"}]}),
                        ));
                    }
                    let page_info = response.pointer("/data/transaction/effects/events/pageInfo");
                    let has_next = page_info
                        .and_then(|info| info.get("hasNextPage"))
                        .and_then(Value::as_bool)
                        .ok_or(RpcError::Unavailable)?;
                    if !has_next {
                        let mut complete = response;
                        complete["data"]["transaction"]["effects"]["events"]["nodes"] =
                            Value::Array(nodes);
                        complete["data"]["transaction"]["effects"]["events"]["pageInfo"]
                            ["hasNextPage"] = Value::Bool(false);
                        return Ok(super::sui_graphql::response(&method, complete));
                    }
                    if page == 20 {
                        return Ok(super::sui_graphql::response(
                            &method,
                            json!({"errors":[{"message":"Sui transaction exceeds 1024 events"}]}),
                        ));
                    }
                    after = page_info
                        .and_then(|info| info.get("endCursor"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    if after.is_none() {
                        return Err(RpcError::Unavailable);
                    }
                }
                unreachable!();
            }
            let response = limited_rpc(&target, self.post_json(url, headers, query)).await?;
            if let Some(expected) = expected_digest {
                if response
                    .pointer("/data/transaction/digest")
                    .and_then(Value::as_str)
                    != Some(expected)
                {
                    return Ok(super::sui_graphql::response(
                        &method,
                        json!({"errors":[{"message":"Sui GraphQL transaction digest mismatch"}]}),
                    ));
                }
            }
            return Ok(super::sui_graphql::response(&method, response));
        }
        if target.as_ref() == "iotal1"
            && body.get("method").and_then(Value::as_str) == Some("iota_getTransactionBlock")
        {
            let response = limited_rpc(&target, self.post_json(url, headers, body.clone())).await?;
            let expected = body.pointer("/params/0").and_then(Value::as_str);
            if response.pointer("/result/digest").and_then(Value::as_str) != expected {
                return Err(RpcError::Remote("IOTA transaction digest mismatch".into()));
            }
            return Ok(response);
        }
        limited_rpc(&target, self.post_json(url, headers, body)).await
    }
    async fn get_json_scoped(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<Value, RpcError> {
        let target = rpc_target_for_call()?;
        limited_rpc(&target, self.get_json(url, headers)).await
    }
    async fn post_text_scoped(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: Value,
    ) -> Result<(u16, String), RpcError> {
        let target = rpc_target_for_call()?;
        limited_rpc(&target, self.post_text(url, headers, body)).await
    }
    async fn get_text_scoped(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<(u16, String), RpcError> {
        let target = rpc_target_for_call()?;
        limited_rpc(&target, self.get_text(url, headers)).await
    }
}

fn rpc_target_for_call() -> Result<Arc<str>, RpcError> {
    match super::rpc_context::rpc_target() {
        Some(target) => Ok(target),
        None if pillar_core::execution::current()
            .is_some_and(|context| context.resources.is_some()) =>
        {
            Err(RpcError::Configuration("RPC target provenance is missing"))
        }
        None => Ok(Arc::from("background")),
    }
}

/// Sets configured headers over the client's own, once each however their names are spelled.
fn apply_headers(
    request: reqwest::RequestBuilder,
    headers: HashMap<String, String>,
) -> Result<reqwest::RequestBuilder, String> {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::try_from(name.as_str())
            .map_err(|_| "invalid provider header name".to_string())?;
        // Hop-by-hop headers describe one connection, not the request; the pooled client would
        // reuse a connection the provider has already closed.
        if matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        ) {
            continue;
        }
        let value = HeaderValue::try_from(value.as_str())
            .map_err(|_| format!("invalid value for provider header {name}"))?;
        match map.get(&name) {
            Some(existing) if *existing != value => {
                return Err(format!("conflicting values for provider header {name}"))
            }
            Some(_) => {}
            None => {
                map.insert(name, value);
            }
        }
    }
    Ok(request.headers(map))
}

async fn limited_rpc<T, F: Future<Output = Result<T, String>>>(
    chain: &str,
    future: F,
) -> Result<T, RpcError> {
    use pillar_core::execution::{current, within_deadline, Outcome};
    // Declared before the permit, so the permit is released first.
    let mut _read_lane = None;
    let mut permit = match current()
        .and_then(|ctx| ctx.resources.map(|resources| (resources, ctx.source_chain)))
    {
        Some((resources, source)) => {
            let lane = if source
                .as_deref()
                .is_some_and(|source| source != "background")
            {
                chain
            } else {
                "background"
            };
            let resource = if lane == "background" {
                None
            } else {
                super::rpc_context::provider_key(chain)
            };
            let acquired = resources
                .rpc
                .acquire_for(lane, Some(resource.as_deref().unwrap_or(chain)))
                .await
                .map_err(RpcError::Admission)?;
            // A READ target call's permits are counted apart, so what fills a lane can be told.
            if lane != "background" && super::rpc_context::in_read_target_scope() {
                _read_lane = Some(pillar_metrics::capacity::enter_read_lane(lane));
            }
            Some(acquired)
        }
        None => None,
    };
    // A deadline already past is a refusal before dispatch, not a provider that was asked and
    // failed to answer in time.
    if current()
        .and_then(|context| context.deadline)
        .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
    {
        if let Some(permit) = &mut permit {
            permit.finish(Outcome::TimedOut);
        }
        return Err(RpcError::Admission(
            pillar_core::execution::BudgetError::Deadline,
        ));
    }
    let maximum =
        if current().is_some_and(|context| context.source_chain.as_deref() == Some("background")) {
            std::time::Duration::from_secs(2)
        } else {
            DEFAULT_RPC_TIMEOUT
        };
    let result = super::rpc_context::rpc_scope(chain, within_deadline(maximum, future)).await;
    if let Some(permit) = &mut permit {
        permit.finish(match &result {
            Ok(Ok(_)) => Outcome::Success,
            Ok(Err(error)) => match json_parser_local_error(error) {
                Some(RpcError::Admission(pillar_core::execution::BudgetError::Closed)) => {
                    Outcome::Shutdown
                }
                Some(RpcError::Admission(_)) => Outcome::Overloaded,
                _ => Outcome::Error,
            },
            Err(_) => Outcome::TimedOut,
        });
    }
    result
        .map_err(|_| RpcError::Remote(super::PROVIDER_RESPONSE_TIMED_OUT.into()))?
        .map_err(|error| json_parser_local_error(&error).unwrap_or(RpcError::Remote(error)))
}

#[async_trait]
pub trait AwsLambdaInvokeClient: Send + Sync + 'static {
    async fn invoke_json(&self, function_name: &str, payload: Value) -> Result<Value, String>;
    async fn invoke_json_scoped(
        &self,
        function_name: &str,
        payload: Value,
    ) -> Result<Value, RpcError> {
        limited_rpc("extra_context", self.invoke_json(function_name, payload)).await
    }
}

#[derive(Clone)]
pub struct AwsSdkLambdaInvokeClient {
    client: aws_sdk_lambda::Client,
}

impl AwsSdkLambdaInvokeClient {
    pub async fn from_region(region: Option<String>) -> Result<Self, String> {
        let mut loader = crate::aws_client::defaults();
        if let Some(region) = region {
            loader = loader.region(aws_config::Region::new(region));
        }
        let config = crate::aws_client::load(loader).await?;
        Ok(Self {
            client: aws_sdk_lambda::Client::new(&config),
        })
    }
}

#[async_trait]
impl AwsLambdaInvokeClient for AwsSdkLambdaInvokeClient {
    async fn invoke_json(&self, function_name: &str, payload: Value) -> Result<Value, String> {
        let mut permit = acquire_json_parse_slot().await?;
        let result = async {
            let payload = serde_json::to_vec(&payload)
                .map_err(|error| format!("Invalid Lambda payload: {error}"))?;
            let response = self
                .client
                .invoke()
                .function_name(function_name)
                .payload(aws_sdk_lambda::primitives::Blob::new(payload))
                .send()
                .await
                .map_err(|error| error.to_string())?;
            if response.function_error().is_some() {
                return Err("Lambda invocation reported a function error".to_string());
            }
            if !(200..300).contains(&response.status_code()) {
                return Err("Lambda invocation returned a non-success status".to_string());
            }
            let Some(payload) = response.payload else {
                return Ok(Value::Null);
            };
            if payload.as_ref().len() > MAX_JSON_RESPONSE_BYTES {
                return Err(format!(
                    "Lambda JSON response exceeds {MAX_JSON_RESPONSE_BYTES} byte limit"
                ));
            }
            parse_json_with_limits(payload.as_ref(), false)
        }
        .await;
        permit.finish(&result);
        result
    }
}

#[derive(Clone, Debug)]
pub struct ReqwestJsonRpcTransport {
    client: reqwest::Client,
    /// For loopback targets only (literal addresses and `localhost`).
    loopback_client: reqwest::Client,
    read_http: read_http::ReadHttp,
}

/// Matches TS RPC_TIMEOUT_MS (packages/multiprovider/src/common.ts:18), plus the
/// same 200ms headroom TS adds over LayerZero's own SLA timeout so a Pillar
/// request isn't cut short before the upstream RPC call would time out on its
/// own (packages/multiprovider/src/common.ts:82-84 comment + evm.ts:304-309).
/// The previous flat 10s here was Rust-only and 5.5x tighter than TS's
/// production default, which risked misclassifying slow-but-healthy RPCs
/// (especially non-EVM chains) as failed.
pub const DEFAULT_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(55_200);

impl ReqwestJsonRpcTransport {
    pub fn new() -> Result<Self, String> {
        let build = |client: reqwest::ClientBuilder| -> Result<reqwest::Client, String> {
            let mut headers = reqwest::header::HeaderMap::new();
            // No content coding is negotiated or decoded, so the answer must not be encoded.
            headers.insert(
                reqwest::header::ACCEPT_ENCODING,
                reqwest::header::HeaderValue::from_static("identity"),
            );
            client
                .use_preconfigured_tls(tls::provider_tls_config(&[b"h2", b"http/1.1"])?)
                .timeout(DEFAULT_RPC_TIMEOUT)
                // A connector started speculatively outlives the request that raced it, and the
                // request timeout does not cover it.
                .connect_timeout(std::time::Duration::from_secs(10))
                .default_headers(headers)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|error| error.to_string())
        };
        Ok(Self {
            client: build(reqwest::Client::builder())?,
            loopback_client: build(reqwest::Client::builder().no_proxy())?,
            read_http: read_http::ReadHttp::new()?,
        })
    }

    fn client_for(&self, url: &str) -> &reqwest::Client {
        let loopback = reqwest::Url::parse(url)
            .map(|url| pillar_config::is_proxy_exempt_target(&url))
            .unwrap_or(false);
        if loopback {
            &self.loopback_client
        } else {
            &self.client
        }
    }
}

#[async_trait]
impl JsonRpcTransport for ReqwestJsonRpcTransport {
    async fn post_json(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: Value,
    ) -> Result<Value, String> {
        let ton_account = super::rpc_context::rpc_target().as_deref() == Some("ton")
            && body.get("method").and_then(Value::as_str) == Some("getAddressInformation");
        let projection = projection::for_post(&body);
        let mut request = self.client_for(&url).post(url).json(&body);
        request = apply_headers(request, headers)?;
        if super::rpc_context::in_read_target_scope() {
            let request = request
                .build()
                .map_err(|error| error.without_url().to_string())?;
            return self.read_http.execute(request).await;
        }
        let response = request
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        if ton_account {
            return bounded_large_json_response(response, MAX_TON_ACCOUNT_RESPONSE_BYTES).await;
        }
        if super::rpc_context::rpc_target().as_deref() == Some("canton") {
            return bounded_large_json_response(response, MAX_CANTON_RESPONSE_BYTES).await;
        }
        match projection {
            Some(projection) => projection::response(response, projection).await,
            None => bounded_json_response(response).await,
        }
    }

    async fn get_json(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<Value, String> {
        let projection = projection::for_get(&url);
        let mut request = self.client_for(&url).get(url);
        request = apply_headers(request, headers)?;
        let response = request
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        match projection {
            Some(projection) => projection::response(response, projection).await,
            None => bounded_json_response(response).await,
        }
    }

    async fn get_aptos_lookup(
        &self,
        url: String,
        headers: HashMap<String, String>,
        lookup: AptosLookup,
    ) -> Result<Option<Value>, String> {
        let projection = projection::for_get(&url);
        let request = apply_headers(self.client_for(&url).get(url), headers)?;
        let response = request
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return aptos_lookup_absence(response, lookup).await;
        }
        let value = match projection {
            Some(projection) => projection::response(response, projection).await?,
            None => bounded_json_response(response).await?,
        };
        Ok(Some(value))
    }
    async fn get_ton_json(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<Value, String> {
        let mut request = self.client_for(&url).get(url);
        request = apply_headers(request, headers)?;
        let response = request
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        bounded_ton_json_response(response).await
    }

    async fn post_text(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: Value,
    ) -> Result<(u16, String), String> {
        let mut request = self.client_for(&url).post(url).json(&body);
        request = apply_headers(request, headers)?;
        bounded_text_response(request.send().await.map_err(|_| FETCH_FAILED.to_string())?).await
    }

    async fn get_text(
        &self,
        url: String,
        headers: HashMap<String, String>,
    ) -> Result<(u16, String), String> {
        let mut request = self.client_for(&url).get(url);
        request = apply_headers(request, headers)?;
        bounded_text_response(request.send().await.map_err(|_| FETCH_FAILED.to_string())?).await
    }

    async fn post_form(
        &self,
        url: String,
        headers: HashMap<String, String>,
        body: String,
    ) -> Result<(u16, String), String> {
        let mut request = self
            .client_for(&url)
            .post(url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body);
        request = apply_headers(request, headers)?;
        bounded_text_response(request.send().await.map_err(|_| FETCH_FAILED.to_string())?).await
    }
}

/// `bounded_json_response`'s refusal of an HTTP 404, which the Aptos REST API returns
/// for a resource or table item that does not exist.
pub(crate) fn is_http_not_found(error: &RpcError) -> bool {
    matches!(error, RpcError::Remote(message) if message.starts_with("Provider returned HTTP 404 "))
}

/// A provider refusing the credential it was sent.
pub(crate) fn is_http_unauthorized(error: &RpcError) -> bool {
    matches!(error, RpcError::Remote(message)
        if message.starts_with("Provider returned HTTP 401 ") || message.starts_with("Provider returned HTTP 403 "))
}

/// This service's own refusal of a response body over the transport limit, as opposed to
/// a provider-reported failure.
pub(crate) fn is_response_size_refusal(error: &RpcError) -> bool {
    matches!(error, RpcError::Remote(message)
        if *message == format!("Provider JSON response exceeds {MAX_JSON_RESPONSE_BYTES} byte limit")
            || *message == format!("Provider JSON exceeds {MAX_JSON_STRING_BYTES} string byte limit"))
}

/// undici's message for a request that never got a response (`TypeError: fetch failed`).
pub(crate) const FETCH_FAILED: &str = "fetch failed";

async fn aptos_lookup_absence(
    response: reqwest::Response,
    lookup: AptosLookup,
) -> Result<Option<Value>, String> {
    const MAX_APTOS_ERROR_BYTES: usize = 4096;
    const NOT_FOUND: &str = "Provider returned HTTP 404 Not Found";
    let expected = lookup
        .absence_code(response.headers())
        .ok_or_else(|| NOT_FOUND.to_string())?;
    let mut permit = acquire_json_parse_slot().await?;
    let result = async {
        let bytes = bounded_response_bytes_with_limit(response, MAX_APTOS_ERROR_BYTES).await?;
        let error = parse_json_with_limits(&bytes, false)
            .map_err(|_| "Malformed Aptos lookup error".to_string())?;
        let code = error.get("error_code").and_then(Value::as_str);
        let matches_lookup = code == Some(expected)
            || (!matches!(lookup, AptosLookup::TransactionByHash)
                && code == Some("version_not_found"));
        if matches_lookup && error.get("message").is_some_and(Value::is_string) {
            Ok(None)
        } else {
            Err(NOT_FOUND.to_string())
        }
    }
    .await;
    permit.finish(&result);
    result
}

async fn bounded_text_response(response: reqwest::Response) -> Result<(u16, String), String> {
    let mut permit = acquire_json_parse_slot().await?;
    let result = async {
        let status = response.status().as_u16();
        let limit = if super::rpc_context::rpc_target().as_deref() == Some("canton") {
            MAX_CANTON_RESPONSE_BYTES
        } else {
            MAX_JSON_RESPONSE_BYTES
        };
        let bytes = bounded_response_bytes_with_limit(response, limit).await?;
        let text = String::from_utf8_lossy(&bytes);
        Ok((
            status,
            text.strip_prefix('\u{feff}').unwrap_or(&text).to_string(),
        ))
    }
    .await;
    permit.finish(&result);
    result
}

async fn bounded_json_response(response: reqwest::Response) -> Result<Value, String> {
    let mut permit = acquire_json_parse_slot().await?;
    let result = async {
        let status = response.status();
        if !status.is_success() {
            return Err(format!("Provider returned HTTP {status}"));
        }
        let bytes = bounded_response_bytes(response).await?;
        parse_json_with_limits(&bytes, false)
    }
    .await;
    permit.finish(&result);
    result
}

const MAX_TON_JSON_DEPTH: usize = MAX_JSON_NESTING;

async fn bounded_ton_json_response(response: reqwest::Response) -> Result<Value, String> {
    let mut permit = acquire_json_parse_slot().await?;
    let result = async {
        let status = response.status();
        if !status.is_success() {
            return Err(format!("Provider returned HTTP {status}"));
        }
        let bytes = bounded_response_bytes(response).await?;
        parse_json_with_limits(&bytes, true)
    }
    .await;
    permit.finish(&result);
    result
}
async fn bounded_large_json_response(
    response: reqwest::Response,
    limit: usize,
) -> Result<Value, String> {
    let mut permit = acquire_json_parse_slot().await?;
    let result = async {
        let status = response.status();
        if !status.is_success() {
            return Err(format!("Provider returned HTTP {status}"));
        }
        let bytes = bounded_response_bytes_with_limit(response, limit).await?;
        parse_json_with_limit(&bytes, true, limit)
    }
    .await;
    permit.finish(&result);
    result
}

async fn bounded_response_bytes(response: reqwest::Response) -> Result<Vec<u8>, String> {
    bounded_response_bytes_with_limit(response, MAX_JSON_RESPONSE_BYTES).await
}

async fn bounded_response_bytes_with_limit(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(format!("Provider JSON response exceeds {limit} byte limit"));
    }
    let timer = start_body_timer();
    let result = async move {
        let mut bytes = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = next_body_chunk(&mut stream).await? {
            if limit == MAX_JSON_RESPONSE_BYTES {
                extend_bounded_json(&mut bytes, &chunk)?;
            } else {
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|len| len > limit)
                {
                    return Err(format!("Provider JSON response exceeds {limit} byte limit"));
                }
                bytes.extend_from_slice(&chunk);
            }
        }
        Ok(bytes)
    }
    .await;
    finish_body_timer(timer, &result);
    result
}

const BODY_STALLED: &str = "Provider response body stalled";

/// Starts timing a provider response body under the chain the read belongs to. The timer records
/// a read that is dropped before it ends, such as one the RPC timeout cuts off, as cancelled.
fn start_body_timer() -> pillar_metrics::capacity::ProviderBodyTimer {
    let chain = super::rpc_context::rpc_target();
    pillar_metrics::capacity::ProviderBodyTimer::start(chain.as_deref().unwrap_or("unscoped"))
}

fn finish_body_timer<T>(
    timer: pillar_metrics::capacity::ProviderBodyTimer,
    result: &Result<T, String>,
) {
    use pillar_metrics::capacity::BodyOutcome;
    timer.finish(match result {
        Ok(_) => BodyOutcome::Ok,
        Err(error) if error == BODY_STALLED => BodyOutcome::Stalled,
        Err(_) => BodyOutcome::Error,
    });
}

/// Bound waits for actual body data, including when the HTTP decoder needs more
/// framing bytes. The RPC deadline still bounds the entire download.
async fn next_body_chunk(
    stream: &mut (impl futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin),
) -> Result<Option<bytes::Bytes>, String> {
    tokio::time::timeout(PROVIDER_BODY_IDLE, async {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| error.without_url().to_string())?;
            if !chunk.is_empty() {
                return Ok(Some(chunk));
            }
        }
        Ok(None)
    })
    .await
    .map_err(|_| BODY_STALLED.to_string())?
}

pub(crate) fn json_parser_local_error(error: &str) -> Option<RpcError> {
    use pillar_core::execution::BudgetError;
    match error {
        JSON_PARSER_OVERLOADED => Some(RpcError::Admission(BudgetError::Overloaded)),
        JSON_PARSER_CLOSED => Some(RpcError::Admission(BudgetError::Closed)),
        JSON_PARSER_UNKNOWN_LANE => Some(RpcError::Configuration(
            "JSON parser target lane is not configured",
        )),
        "RPC target provenance is missing" => {
            Some(RpcError::Configuration("RPC target provenance is missing"))
        }
        _ => None,
    }
}

struct JsonParseWaiter;

impl Drop for JsonParseWaiter {
    fn drop(&mut self) {
        JSON_PARSE_WAITERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

struct JsonParsePermit {
    budget: Option<pillar_core::execution::BudgetPermit>,
    _entity: Option<tokio::sync::OwnedSemaphorePermit>,
    _target: Option<tokio::sync::OwnedSemaphorePermit>,
    _global: tokio::sync::OwnedSemaphorePermit,
}

type ParsePartitionMap = Mutex<HashMap<Arc<str>, Weak<tokio::sync::Semaphore>>>;
static PARSE_PARTITIONS: LazyLock<ParsePartitionMap> = LazyLock::new(Default::default);

fn parse_partition(key: Arc<str>, limit: usize) -> Arc<tokio::sync::Semaphore> {
    let mut entries = PARSE_PARTITIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(partition) = entries.get(&key).and_then(Weak::upgrade) {
        return partition;
    }
    entries.retain(|_, partition| partition.strong_count() != 0);
    let partition = Arc::new(tokio::sync::Semaphore::new(limit));
    entries.insert(key, Arc::downgrade(&partition));
    partition
}

async fn acquire_entity_parser(
    partition: Option<Arc<tokio::sync::Semaphore>>,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, tokio::sync::AcquireError> {
    match partition {
        Some(partition) => partition.acquire_owned().await.map(Some),
        None => Ok(None),
    }
}

impl JsonParsePermit {
    fn finish<T>(&mut self, result: &Result<T, String>) {
        if let Some(budget) = &mut self.budget {
            budget.finish(if result.is_ok() {
                pillar_core::execution::Outcome::Success
            } else {
                pillar_core::execution::Outcome::Error
            });
        }
    }
}

async fn acquire_json_parse_slot() -> Result<JsonParsePermit, String> {
    use pillar_core::execution::{current, BudgetError};
    let target = super::rpc_context::rpc_target();
    let resource = target.as_deref().and_then(super::rpc_context::provider_key);
    if super::rpc_context::in_read_target_scope() {
        let target = target.unwrap_or_else(|| Arc::from("read"));
        let entity = resource.map(|key| parse_partition(key, PARSER_ENTITY_SLOTS));
        let admitted =
            pillar_core::execution::within_deadline(std::time::Duration::from_secs(2), async {
                let entity = acquire_entity_parser(entity).await?;
                let per_target = parse_partition(target, MAX_CONCURRENT_JSON_PARSERS - 1)
                    .acquire_owned()
                    .await?;
                let global = READ_JSON_PARSE_SLOTS.clone().acquire_owned().await?;
                Ok::<_, tokio::sync::AcquireError>((entity, per_target, global))
            })
            .await;
        // A wait that ends in capacity refusal is a local admission outcome, not a lost vote.
        let (entity, per_target, global) = match admitted {
            Ok(Ok(permits)) => permits,
            Ok(Err(_)) => return Err(JSON_PARSER_CLOSED.to_string()),
            Err(_) => return Err(JSON_PARSER_OVERLOADED.to_string()),
        };
        return Ok(JsonParsePermit {
            budget: None,
            _entity: entity,
            _target: Some(per_target),
            _global: global,
        });
    }
    let context = current();
    if let Some(resources) = context
        .as_ref()
        .and_then(|context| context.resources.as_ref())
    {
        let lane = match context
            .as_ref()
            .and_then(|context| context.source_chain.as_deref())
        {
            Some(source) if source != "background" => {
                target.ok_or_else(|| "RPC target provenance is missing".to_string())?
            }
            _ => Arc::from("background"),
        };
        let mut permit = resources
            .parser
            .acquire_for(&lane, resource.as_deref())
            .await
            .map_err(|error| match error {
                BudgetError::Deadline | BudgetError::WaitExpired | BudgetError::Overloaded => {
                    JSON_PARSER_OVERLOADED.to_string()
                }
                BudgetError::Closed => JSON_PARSER_CLOSED.to_string(),
                BudgetError::UnknownLane => JSON_PARSER_UNKNOWN_LANE.to_string(),
            })?;
        let permit_global = match pillar_core::execution::within_deadline(
            std::time::Duration::from_secs(2),
            JSON_PARSE_SLOTS.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => {
                permit.finish(pillar_core::execution::Outcome::Overloaded);
                return Err(JSON_PARSER_OVERLOADED.to_string());
            }
        };
        return Ok(JsonParsePermit {
            budget: Some(permit),
            _entity: None,
            _target: None,
            _global: permit_global,
        });
    }
    let entity = resource.map(|key| parse_partition(key, PARSER_ENTITY_SLOTS));
    let try_slots = || {
        let per_entity = entity
            .as_ref()
            .map(|partition| partition.clone().try_acquire_owned())
            .transpose()
            .ok()?;
        let global = JSON_PARSE_SLOTS.clone().try_acquire_owned().ok()?;
        Some((per_entity, global))
    };
    let (entity, global) = if let Some(permits) = try_slots() {
        permits
    } else {
        JSON_PARSE_WAITERS
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |waiting| (waiting < MAX_WAITING_JSON_PARSERS).then_some(waiting + 1),
            )
            .map_err(|_| JSON_PARSER_OVERLOADED.to_string())?;
        let _waiter = JsonParseWaiter;
        pillar_core::execution::within_deadline(DEFAULT_RPC_TIMEOUT, async {
            let per_entity = acquire_entity_parser(entity).await?;
            let global = JSON_PARSE_SLOTS.clone().acquire_owned().await?;
            Ok::<_, tokio::sync::AcquireError>((per_entity, global))
        })
        .await
        .map_err(|_| JSON_PARSER_OVERLOADED.to_string())?
        .map_err(|_| JSON_PARSER_OVERLOADED.to_string())?
    };
    Ok(JsonParsePermit {
        budget: None,
        _entity: entity,
        _target: None,
        _global: global,
    })
}

pub(crate) async fn parse_bounded_json(bytes: &[u8], ton: bool) -> Result<Value, String> {
    let mut permit = acquire_json_parse_slot().await?;
    let result = parse_json_with_limits(bytes, ton);
    permit.finish(&result);
    result
}

/// A Canton body read under `MAX_CANTON_RESPONSE_BYTES`, parsed under the same.
pub(crate) async fn parse_bounded_large_json(bytes: &[u8]) -> Result<Value, String> {
    let mut permit = acquire_json_parse_slot().await?;
    let result = parse_json_with_limit(bytes, true, MAX_CANTON_RESPONSE_BYTES);
    permit.finish(&result);
    result
}

pub(crate) fn parse_json_with_limits(bytes: &[u8], ton: bool) -> Result<Value, String> {
    parse_json_with_limit(bytes, ton, MAX_JSON_RESPONSE_BYTES)
}

fn parse_json_with_limit(bytes: &[u8], ton: bool, limit: usize) -> Result<Value, String> {
    if bytes.len() > limit {
        return Err(format!("Provider JSON response exceeds {limit} byte limit"));
    }
    let (depth_limit, node_limit) = if ton {
        (MAX_TON_JSON_DEPTH, MAX_TON_JSON_PARSE_NODES)
    } else {
        (128, MAX_JSON_PARSE_NODES)
    };
    ensure_json_parse_budget(bytes, depth_limit, node_limit, limit)?;
    if !ton {
        return pillar_core::json::parse_value_slice(bytes).map_err(|error| error.to_string());
    }
    #[allow(clippy::disallowed_methods)] // Wrapped in UntrustedValue below.
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    deserializer.disable_recursion_limit();
    let guarded = serde_stacker::Deserializer::new(&mut deserializer);
    let pillar_core::json::UntrustedValue(value) =
        <pillar_core::json::UntrustedValue as serde::Deserialize>::deserialize(guarded)
            .map_err(|error| error.to_string())?;
    if let Err(error) = deserializer.end() {
        drop_json_value_safely(value);
        return Err(error.to_string());
    }
    Ok(value)
}

fn ensure_json_parse_budget(
    bytes: &[u8],
    depth_limit: usize,
    node_limit: usize,
    string_limit: usize,
) -> Result<(), String> {
    let mut depth = 0usize;
    let mut nodes = 0usize;
    let mut string_bytes = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_scalar = false;
    for &byte in bytes {
        if in_string {
            string_bytes = string_bytes.saturating_add(1);
            if string_bytes > string_limit {
                return Err(format!(
                    "Provider JSON exceeds {string_limit} string byte limit"
                ));
            }
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        if in_scalar {
            if !matches!(
                byte,
                b' ' | b'\n' | b'\r' | b'\t' | b'{' | b'[' | b'}' | b']' | b',' | b':' | b'"'
            ) {
                continue;
            }
            in_scalar = false;
        }
        match byte {
            b'"' => {
                in_string = true;
                nodes = nodes.saturating_add(1);
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > depth_limit {
                    return Err(format!("Provider JSON exceeds {depth_limit} nesting limit"));
                }
                nodes = nodes.saturating_add(1);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' | b':' => nodes = nodes.saturating_add(1),
            b't' | b'f' | b'n' | b'-' | b'0'..=b'9' => {
                in_scalar = true;
                nodes = nodes.saturating_add(1);
            }
            _ => {}
        }
        if nodes > node_limit {
            return Err(format!(
                "Provider JSON exceeds {node_limit} structural parse-cost limit"
            ));
        }
    }
    Ok(())
}
pub(crate) fn drop_json_value_safely(value: Value) {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Array(values) => {
                for child in values {
                    if matches!(&child, Value::Array(_) | Value::Object(_)) {
                        pending.push(child);
                    }
                }
            }
            Value::Object(values) => {
                for (_, child) in values {
                    if matches!(&child, Value::Array(_) | Value::Object(_)) {
                        pending.push(child);
                    }
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
}

fn accumulate_paginated_response_bytes(total: usize, response: &Value) -> Option<usize> {
    total
        .checked_add(serialized_json_bytes(response)?)
        .filter(|bytes| *bytes <= MAX_PAGINATED_RESPONSE_BYTES)
}

// Accumulated pages outlive their parser permit, so together they get one response's budget.
fn accumulate_paginated_structural_cost(total: usize, items: &[Value]) -> Option<usize> {
    let mut total = total;
    let mut pending = items.iter().collect::<Vec<_>>();
    while let Some(value) = pending.pop() {
        let cost = match value {
            Value::Array(values) => {
                pending.extend(values);
                values.len().max(1)
            }
            Value::Object(values) => {
                pending.extend(values.values());
                values.len().checked_mul(3)?.max(1)
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 1,
        };
        total = total
            .checked_add(cost)
            .filter(|units| *units <= MAX_JSON_PARSE_NODES)?;
    }
    Some(total)
}

fn serialized_json_bytes(value: &Value) -> Option<usize> {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("serialized size overflow"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}
fn extend_bounded_json(buffer: &mut Vec<u8>, chunk: &[u8]) -> Result<(), String> {
    if buffer
        .len()
        .checked_add(chunk.len())
        .is_none_or(|length| length > MAX_JSON_RESPONSE_BYTES)
    {
        return Err(format!(
            "Provider JSON response exceeds {MAX_JSON_RESPONSE_BYTES} byte limit"
        ));
    }
    buffer.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn aptos_absence_requires_the_lookup_code_and_a_covered_version() {
        let response = |code: &str, tip: u64, oldest: u64| {
            reqwest::Response::from(
                http::Response::builder()
                    .status(404)
                    .header("x-aptos-ledger-version", tip)
                    .header("x-aptos-ledger-oldest-version", oldest)
                    .body(json!({"message":"not found", "error_code":code}).to_string())
                    .unwrap(),
            )
        };
        let lookup = AptosLookup::BlockByVersion(42);
        assert_eq!(
            aptos_lookup_absence(response("version_not_found", 42, 40), lookup).await,
            Ok(None)
        );
        for (code, tip, oldest) in [
            ("version_not_found", 41, 40),
            ("version_not_found", 45, 43),
            ("transaction_not_found", 45, 40),
        ] {
            assert!(aptos_lookup_absence(response(code, tip, oldest), lookup)
                .await
                .is_err());
        }
        assert_eq!(
            aptos_lookup_absence(
                response("transaction_not_found", 45, 40),
                AptosLookup::TransactionByHash
            )
            .await,
            Ok(None)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn provider_body_idle_limit_counts_time_without_data() {
        let mut stream =
            futures::stream::iter([Ok(bytes::Bytes::new())]).chain(futures::stream::pending());
        assert_eq!(
            next_body_chunk(&mut stream).await,
            Err("Provider response body stalled".into())
        );
    }

    fn capacity_text() -> String {
        pillar_metrics::PillarMetrics::new().render_prometheus("test", "test")
    }

    /// The value of the exposition line that starts with `series`; the capacity families are
    /// process-wide, so a test reads only the series its own label names.
    fn sample(text: &str, series: &str) -> f64 {
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("no series {series}\n{text}"))
            .parse()
            .unwrap()
    }

    fn response_of(
        body: impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static,
    ) -> reqwest::Response {
        reqwest::Response::from(http::Response::new(reqwest::Body::wrap_stream(body)))
    }

    /// GA-345: a body is read while its parser slot is held, so how long honest providers take to
    /// send one is what any cap on that time has to be set from.
    #[tokio::test(start_paused = true)]
    async fn provider_body_time_is_recorded_by_chain_and_outcome() {
        use super::super::rpc_context::rpc_scope;
        let ok = futures::stream::unfold(0usize, |step| async move {
            let chunk: &'static str = ["[1,", " 2,", " 3]"].get(step)?;
            tokio::time::sleep(Duration::from_secs(2)).await;
            Some((Ok(bytes::Bytes::from_static(chunk.as_bytes())), step + 1))
        });
        let value = rpc_scope("test-body-ok", bounded_json_response(response_of(ok)))
            .await
            .unwrap();
        assert_eq!(value, json!([1, 2, 3]));

        let stalled = futures::stream::iter([Ok(bytes::Bytes::from_static(b"[1,"))])
            .chain(futures::stream::pending());
        let error = rpc_scope(
            "test-body-stalled",
            bounded_json_response(response_of(stalled)),
        )
        .await
        .unwrap_err();
        assert_eq!(error, "Provider response body stalled");

        let oversized =
            futures::stream::iter((0..5).map(|_| Ok(bytes::Bytes::from(vec![b' '; 1024 * 1024]))));
        let error = rpc_scope(
            "test-body-error",
            bounded_json_response(response_of(oversized)),
        )
        .await
        .unwrap_err();
        assert!(error.contains("exceeds"), "{error}");

        let text = capacity_text();
        let series = |chain: &str, outcome: &str, suffix: &str| {
            format!(
                "pillar_provider_body_seconds_{suffix}{{chain=\"{chain}\",outcome=\"{outcome}\""
            )
        };
        assert_eq!(
            sample(
                &text,
                &format!("{}}}", series("test-body-ok", "ok", "count"))
            ),
            1.0
        );
        // Three two-second chunks: past the 5 s bucket, within the 10 s one.
        let bucket = |le: &str| {
            format!("pillar_provider_body_seconds_bucket{{chain=\"test-body-ok\",le=\"{le}\",outcome=\"ok\"}}")
        };
        assert_eq!(sample(&text, &bucket("5")), 0.0);
        assert_eq!(sample(&text, &bucket("10")), 1.0);
        for (chain, outcome) in [
            ("test-body-stalled", "stalled"),
            ("test-body-error", "error"),
        ] {
            assert_eq!(
                sample(&text, &format!("{}}}", series(chain, outcome, "count"))),
                1.0,
                "{chain}"
            );
        }
    }

    /// The projected block path streams its body to a blocking parser, a separate read loop. A
    /// paused clock does not advance while a blocking task runs, so this one uses real time.
    #[tokio::test]
    async fn a_projected_body_is_timed_like_any_other() {
        use super::super::rpc_context::rpc_scope;
        let body = futures::stream::unfold(0usize, |step| async move {
            let chunk: &'static str = [
                r#"{"jsonrpc":"2.0","id":1,"#,
                r#""result":{"number":"0x10","#,
                r#""hash":"0xab"}}"#,
            ]
            .get(step)?;
            tokio::time::sleep(Duration::from_millis(40)).await;
            Some((Ok(bytes::Bytes::from_static(chunk.as_bytes())), step + 1))
        });
        let node = projection::for_post(&json!({"method": "eth_getBlockByNumber"})).unwrap();
        let value = rpc_scope(
            "test-body-projected",
            projection::response(response_of(body), node),
        )
        .await
        .unwrap();
        assert_eq!(value["result"]["number"], "0x10");
        let text = capacity_text();
        assert_eq!(
            sample(
                &text,
                "pillar_provider_body_seconds_count{chain=\"test-body-projected\",outcome=\"ok\"}"
            ),
            1.0
        );
        // Three 40 ms chunks: inside the 1 s bucket.
        assert_eq!(
            sample(
                &text,
                "pillar_provider_body_seconds_bucket{chain=\"test-body-projected\",le=\"1\",outcome=\"ok\"}"
            ),
            1.0
        );
    }

    fn lane_resources(lane: &str) -> Arc<pillar_core::execution::ExecutionResources> {
        use pillar_core::execution::{BudgetLimits, ExecutionResources, FairBudget};
        let budget = || {
            FairBudget::new(
                vec![lane.to_string(), "background".to_string()],
                BudgetLimits {
                    active: 8,
                    per_lane: 4,
                    waiting: 8,
                    per_lane_waiting: 2,
                    wait: Duration::from_secs(1),
                },
            )
            .unwrap()
        };
        Arc::new(ExecutionResources {
            signing: budget(),
            rpc: budget(),
            kms: budget(),
            parser: budget(),
        })
    }

    /// GA-383: READ target calls take their lane's permits like every other call, so the lane
    /// total alone cannot say whether READ is what fills it.
    #[tokio::test]
    async fn read_target_calls_are_told_apart_in_their_rpc_lane() {
        use super::super::rpc_context::read_target_scope;
        let lane = "test-read-share";
        let resources = lane_resources(lane);
        let mut context = pillar_core::execution::RequestContext::new(Duration::from_secs(5));
        context.resources = Some(resources.clone());
        context.source_chain = Some(Arc::from(lane));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let hold = |barrier: Arc<tokio::sync::Barrier>| async move {
            barrier.wait().await;
            Ok::<_, String>(())
        };
        context
            .scope(async {
                // A call that is not a READ target call, alone: the lane fills, READ does not.
                limited_rpc(lane, async { Ok::<_, String>(()) })
                    .await
                    .unwrap();
                let mut metrics = pillar_metrics::PillarMetrics::new();
                metrics.attach_execution(resources.clone());
                let before = metrics.render_prometheus("test", "test");
                assert_eq!(
                    sample(
                        &before,
                        &format!("pillar_rpc_lane_active_peak{{lane=\"{lane}\"}}")
                    ),
                    1.0
                );
                assert_eq!(
                    sample(
                        &before,
                        &format!("pillar_rpc_lane_read_active_peak{{lane=\"{lane}\"}}")
                    ),
                    0.0
                );
                // A READ target call and another call hold the lane together.
                let (read, other) = tokio::join!(
                    read_target_scope(limited_rpc(lane, hold(barrier.clone()))),
                    limited_rpc(lane, hold(barrier.clone())),
                );
                read.unwrap();
                other.unwrap();
            })
            .await;
        let mut metrics = pillar_metrics::PillarMetrics::new();
        metrics.attach_execution(resources);
        let text = metrics.render_prometheus("test", "test");
        assert_eq!(
            sample(
                &text,
                &format!("pillar_rpc_lane_active_peak{{lane=\"{lane}\"}}")
            ),
            2.0
        );
        assert_eq!(
            sample(
                &text,
                &format!("pillar_rpc_lane_read_active_peak{{lane=\"{lane}\"}}")
            ),
            1.0
        );
        assert_eq!(
            sample(&text, &format!("pillar_rpc_lane_active{{lane=\"{lane}\"}}")),
            0.0
        );
    }

    #[test]
    fn bounded_json_buffer_rejects_oversized_provider_response() {
        let mut buffer = vec![0; MAX_JSON_RESPONSE_BYTES];
        assert!(extend_bounded_json(&mut buffer, &[0])
            .unwrap_err()
            .contains("exceeds"));
        assert_eq!(buffer.len(), MAX_JSON_RESPONSE_BYTES);
    }
    #[test]
    fn paginated_response_budget_is_cumulative_across_pages() {
        let response = Value::String("x".repeat(MAX_PAGINATED_RESPONSE_BYTES / 2));
        let total = accumulate_paginated_response_bytes(0, &response).unwrap();
        assert!(total < MAX_PAGINATED_RESPONSE_BYTES);
        assert!(accumulate_paginated_response_bytes(total, &response).is_none());
    }
    #[tokio::test]
    async fn bounded_value_parser_rejects_structural_cost_before_value_construction() {
        let broad = format!(
            "[{}]",
            std::iter::repeat_n(r#"{"k":null}"#, 200_000)
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(broad.len() < MAX_JSON_RESPONSE_BYTES);
        assert!(parse_bounded_json(broad.as_bytes(), false).await.is_err());
        assert!(
            parse_bounded_json(br#"{"events":[{"trace":{"tx_hash":"source"}}]}"#, true)
                .await
                .is_ok()
        );
    }
    #[derive(Clone, Default)]
    struct IotaPageTransport(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait]
    impl JsonRpcTransport for IotaPageTransport {
        async fn post_json(
            &self,
            _: String,
            _: HashMap<String, String>,
            body: Value,
        ) -> Result<Value, String> {
            use std::sync::atomic::Ordering;
            self.0.fetch_add(1, Ordering::SeqCst);
            let start = body["params"][1].as_u64().unwrap_or(0) as usize;
            let end = (start + 50).min(51);
            let data = (start..end)
                .map(|_| json!({"id":{"txDigest":"digest"}}))
                .collect::<Vec<_>>();
            Ok(
                json!({"jsonrpc":"2.0","id":1,"result":{"data":data,"hasNextPage":end<51,"nextCursor":if end<51 {Value::from(end as u64)} else {Value::Null}}}),
            )
        }

        async fn get_json(&self, _: String, _: HashMap<String, String>) -> Result<Value, String> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn iota_query_events_dispatch_follows_the_chain_cursor() {
        let transport = IotaPageTransport::default();
        let body = json!({"jsonrpc":"2.0","id":1,"method":"iotax_queryEvents","params":[{"Transaction":"digest"},null,50,false]});
        let response = crate::provider_health::rpc_scope("iotal1", async {
            transport
                .post_json_scoped("https://iota.example".into(), HashMap::new(), body)
                .await
        })
        .await
        .unwrap();
        assert_eq!(response["result"]["data"].as_array().unwrap().len(), 51);
        assert_eq!(transport.0.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
    #[derive(Clone)]
    struct WrongIotaDigest;

    #[async_trait]
    impl JsonRpcTransport for WrongIotaDigest {
        async fn post_json(
            &self,
            _: String,
            _: HashMap<String, String>,
            _: Value,
        ) -> Result<Value, String> {
            Ok(json!({"jsonrpc":"2.0","id":1,"result":{"digest":"another-digest"}}))
        }

        async fn get_json(&self, _: String, _: HashMap<String, String>) -> Result<Value, String> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn iota_transaction_read_rejects_a_different_digest() {
        let result = crate::provider_health::rpc_scope("iotal1", async {
            WrongIotaDigest
                .post_json_scoped(
                    "https://iota.example".into(),
                    HashMap::new(),
                    json!({"jsonrpc":"2.0","id":1,"method":"iota_getTransactionBlock","params":["requested-digest",{"showEvents":true}]}),
                )
                .await
        })
        .await;
        assert!(
            matches!(result, Err(RpcError::Remote(message)) if message.contains("digest mismatch"))
        );
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    fn request(headers: &[(&str, &str)]) -> Result<reqwest::Request, String> {
        let headers = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        apply_headers(
            reqwest::Client::new()
                .post("https://rpc.example")
                .json(&json!({})),
            headers,
        )?
        .build()
        .map_err(|error| error.to_string())
    }

    #[test]
    fn a_configured_content_type_replaces_the_one_the_client_sets() {
        let request = request(&[("Content-Type", "application/json")]).unwrap();
        assert_eq!(request.headers().get_all("content-type").iter().count(), 1);
    }

    #[test]
    fn one_header_spelled_two_ways_is_sent_once() {
        let request =
            request(&[("Authorization", "Bearer a"), ("authorization", "Bearer a")]).unwrap();
        assert_eq!(request.headers().get_all("authorization").iter().count(), 1);
    }

    #[test]
    fn one_header_with_two_values_is_refused() {
        let error =
            request(&[("Authorization", "Bearer a"), ("authorization", "Bearer b")]).unwrap_err();
        assert!(error.contains("authorization"), "{error}");
        assert!(!error.contains("Bearer"), "{error}");
    }
}

#[cfg(test)]
mod canton_budget_tests {
    use super::*;

    const FIVE_MIB: usize = 5 * 1024 * 1024;

    fn response(body: String) -> reqwest::Response {
        reqwest::Response::from(http::Response::new(body))
    }

    fn big_json(bytes: usize) -> String {
        format!(r#"{{"events":["{}"]}}"#, "a".repeat(bytes))
    }

    #[tokio::test]
    async fn a_canton_scan_above_the_default_cap_is_read_whole_and_other_chains_still_refuse_it() {
        let body = big_json(FIVE_MIB);
        let (_, text) = super::super::rpc_context::rpc_scope(
            "canton",
            bounded_text_response(response(body.clone())),
        )
        .await
        .unwrap();
        assert_eq!(text.len(), body.len());
        let error =
            super::super::rpc_context::rpc_scope("evm", bounded_text_response(response(body)))
                .await
                .unwrap_err();
        assert!(error.contains("exceeds"), "{error}");
    }

    #[tokio::test]
    async fn a_canton_ledger_update_above_the_default_cap_is_parsed_and_the_canton_cap_still_holds()
    {
        let value =
            bounded_large_json_response(response(big_json(FIVE_MIB)), MAX_CANTON_RESPONSE_BYTES)
                .await
                .unwrap();
        assert_eq!(value["events"][0].as_str().unwrap().len(), FIVE_MIB);
        let error = bounded_large_json_response(
            response(big_json(MAX_CANTON_RESPONSE_BYTES)),
            MAX_CANTON_RESPONSE_BYTES,
        )
        .await
        .unwrap_err();
        assert!(error.contains("exceeds"), "{error}");
    }

    #[tokio::test]
    async fn the_canton_parser_takes_what_the_default_parser_refuses() {
        let body = big_json(FIVE_MIB);
        assert!(parse_bounded_json(body.as_bytes(), false).await.is_err());
        assert!(parse_bounded_large_json(body.as_bytes()).await.is_ok());
    }
}
