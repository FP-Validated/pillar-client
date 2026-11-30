use super::*;

pub(crate) async fn probe_aptos_provider_health<T>(
    transport: T,
    url: String,
    headers: HashMap<String, String>,
) -> Result<ProviderHealthEntry, RpcError>
where
    T: JsonRpcTransport,
{
    let started_at = Instant::now();
    let result = get_aptos_ledger_json(&transport, url.clone(), headers).await;
    let response = match result {
        Ok(response) => aptos_health_numeric_response(&response).unwrap_or(Value::Null),
        Err(RpcError::Remote(error)) => Value::String(error),
        Err(error) => health_error_response(error)?,
    };

    Ok(normalize_provider_health_entry(
        url,
        response,
        Some(started_at.elapsed().as_millis() as u64),
    ))
}

/// The Aptos-family ledger resource at `url`, read as both health probing and the signing
/// path's latest-ledger checks need it. A gateway that serves the ledger base as `/v1/`
/// redirects `/v1`, and redirects are not followed; the configured spelling is only known to
/// differ, so the slash is retried. One helper keeps the probe and the foreground read judging a
/// provider by the same effective URL (GA-381).
pub(crate) async fn get_aptos_ledger_json<T>(
    transport: &T,
    url: String,
    headers: HashMap<String, String>,
) -> Result<Value, RpcError>
where
    T: JsonRpcTransport,
{
    match transport
        .get_json_scoped(url.clone(), headers.clone())
        .await
    {
        Err(RpcError::Remote(message)) if message.starts_with("Provider returned HTTP 30") => {
            transport.get_json_scoped(format!("{url}/"), headers).await
        }
        other => other,
    }
}

pub(crate) async fn probe_aptos_indexer_provider_health<T>(
    transport: T,
    request: AptosIndexerProviderHealthRequest,
) -> Result<ProviderHealthEntry, RpcError>
where
    T: JsonRpcTransport,
{
    let started_at = Instant::now();
    let response = match transport
        .post_json_scoped(request.request_url, request.headers, request.body)
        .await
    {
        Ok(response) => match request.kind {
            AptosIndexerHealthKind::NoCode => response
                .get("data")
                .and_then(|data| data.get("processor_status"))
                .and_then(|processor_status| processor_status.get(0))
                .and_then(|status| status.get("last_success_version"))
                .cloned()
                .unwrap_or(Value::Null),
            AptosIndexerHealthKind::Movement => response
                .get("data")
                .and_then(|data| data.get("events"))
                .and_then(|events| events.get(0))
                .and_then(|event| event.get("transaction_version"))
                .cloned()
                .unwrap_or(Value::Null),
        },
        Err(RpcError::Remote(error)) => Value::String(error),
        Err(error) => health_error_response(error)?,
    };

    let mut entry = normalize_provider_health_entry(
        request.report_url,
        response,
        Some(started_at.elapsed().as_millis() as u64),
    );
    entry.diagnostic = true;
    Ok(entry)
}

pub(crate) fn aptos_health_numeric_response(response: &Value) -> Option<Value> {
    response
        .get("chain_id")
        .cloned()
        .or_else(|| response.get("ledger_version").cloned())
        .or_else(|| response.get("block_height").cloned())
}
