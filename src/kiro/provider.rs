//! Kiro API Provider
//!
//! 核心组件，负责与 Kiro API 通信
//! 支持流式和非流式请求
//! 支持多凭据故障转移和重试
//! 支持按凭据级 endpoint 切换不同 Kiro API 端点

use reqwest::Client;
use reqwest::header::HeaderMap;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

use crate::http_client::{ProxyConfig, build_client};
use crate::kiro::endpoint::{KiroEndpoint, RequestContext};
use crate::kiro::machine_id;
use crate::kiro::model::credentials::KiroCredentials;
use crate::kiro::token_manager::{AllCredentialsCoolingDownError, MultiTokenManager};
use crate::model::config::TlsBackend;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// 每个凭据的最大重试次数
const MAX_RETRIES_PER_CREDENTIAL: usize = 3;

/// 常规重试预算上限；可用凭据更多时仍保证至少完整遍历一轮。
const MAX_TOTAL_RETRIES: usize = 64;

/// 上游 Retry-After 的下限：只防 0 秒，不再强行抬高上游给的更短等待。
const MIN_RATE_LIMIT_COOLDOWN_SECS: u64 = 1;
const MAX_RATE_LIMIT_COOLDOWN_SECS: u64 = 300;
/// 单请求内等待全凭据冷却的预算上限，防止配置过大导致请求长时间挂起。
const MAX_RATE_LIMIT_WAIT_BUDGET_SECS: u64 = 60;
/// 冷却结束后重试前的随机抖动上限，避免同时等待的请求在同一瞬间涌向同一张凭据。
const RATE_LIMIT_WAIT_JITTER_MAX_MS: u64 = 500;
/// 429 日志中记录的上游响应体最大字符数。
const RATE_LIMIT_LOG_BODY_MAX_CHARS: usize = 500;

/// API 调用结果：响应 + 实际使用的凭据 ID
///
/// 凭据 ID 用于缓存指纹追踪——模拟的 prompt cache 按凭据隔离，
/// 调用方需要知道这次请求最终落在哪个凭据上。
pub struct ApiCallResult {
    pub response: reqwest::Response,
    pub credential_id: u64,
    /// 流式请求探测首帧时已读出的首个数据块；必须排在 `response` 剩余 body 之前。
    first_chunk: Option<bytes::Bytes>,
}

impl ApiCallResult {
    /// 取出完整 body 流（先回放探测时读出的首个数据块，再接剩余 body）。
    pub fn into_body_stream(
        self,
    ) -> impl futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> {
        use futures::StreamExt;
        futures::stream::iter(self.first_chunk.map(Ok)).chain(self.response.bytes_stream())
    }
}

/// 上游返回 2xx 但 body 零字节（空流）时，同一请求内的额外重试次数。
const EMPTY_STREAM_MAX_RETRIES: usize = 2;

/// 读取流式响应的首个数据块。
///
/// 返回 `None` 表示上游 2xx 但 body 在任何字节之前就结束（或首包读取失败），
/// 此时尚未向客户端写出任何内容，可以安全重试。
async fn probe_first_chunk(mut result: ApiCallResult) -> Option<ApiCallResult> {
    match result.response.chunk().await {
        Ok(Some(chunk)) if !chunk.is_empty() => {
            result.first_chunk = Some(chunk);
            Some(result)
        }
        Ok(_) => None,
        Err(e) => {
            tracing::warn!("读取流式首包失败，按空流处理: {}", e);
            None
        }
    }
}

/// 空流时重试 `call`；每次重试都是整个请求级别的重试，不改变任何凭据的全局状态。
async fn retry_on_empty_stream<F, Fut>(
    max_retries: usize,
    mut call: F,
) -> anyhow::Result<ApiCallResult>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<ApiCallResult>>,
{
    for attempt in 0..=max_retries {
        let result = call().await?;
        let credential_id = result.credential_id;
        if let Some(result) = probe_first_chunk(result).await {
            return Ok(result);
        }
        tracing::warn!(
            credential_id,
            attempt = attempt + 1,
            max_attempts = max_retries + 1,
            "上游返回 2xx 但流为空（0 字节），不计入凭据失败，重试本次请求"
        );
        if attempt < max_retries {
            sleep(KiroProvider::retry_delay(attempt)).await;
        }
    }
    anyhow::bail!(
        "流式 API 上游连续 {} 次返回空流（HTTP 2xx 但无任何数据）",
        max_retries + 1
    )
}

/// Collects the final metering value and persists it once per upstream request.
#[derive(Clone)]
pub struct MeteringRecorder {
    token_manager: Arc<MultiTokenManager>,
    credential_id: u64,
    latest_credits: Arc<Mutex<Option<f64>>>,
    committed: Arc<AtomicBool>,
}

impl MeteringRecorder {
    pub fn observe(&self, credits: Option<f64>) {
        let Some(credits) = credits else { return };
        if credits.is_finite() && credits >= 0.0 {
            *self.latest_credits.lock() = Some(credits);
        }
    }

    pub fn commit(&self) {
        if self
            .committed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && let Some(credits) = *self.latest_credits.lock()
        {
            self.token_manager
                .report_metering_usage(self.credential_id, credits);
        }
    }
}

/// Kiro API Provider
///
/// 核心组件，负责与 Kiro API 通信
/// 支持多凭据故障转移和重试机制
/// 按凭据 `endpoint` 字段选择 [`KiroEndpoint`] 实现
pub struct KiroProvider {
    token_manager: Arc<MultiTokenManager>,
    /// 全局代理配置（用于凭据无自定义代理时的回退）
    global_proxy: Option<ProxyConfig>,
    /// Client 缓存：key = effective proxy config, value = reqwest::Client
    /// 不同代理配置的凭据使用不同的 Client，共享相同代理的凭据复用 Client
    client_cache: Mutex<HashMap<Option<ProxyConfig>, Client>>,
    /// TLS 后端配置
    tls_backend: TlsBackend,
    /// 端点实现注册表（key: endpoint 名称）
    endpoints: HashMap<String, Arc<dyn KiroEndpoint>>,
    /// 默认端点名称（凭据未指定 endpoint 时使用）
    default_endpoint: String,
}

impl KiroProvider {
    pub fn metering_recorder(&self, credential_id: u64) -> MeteringRecorder {
        MeteringRecorder {
            token_manager: self.token_manager.clone(),
            credential_id,
            latest_credits: Arc::new(Mutex::new(None)),
            committed: Arc::new(AtomicBool::new(false)),
        }
    }
    /// 创建带代理配置和端点注册表的 KiroProvider 实例
    ///
    /// # Arguments
    /// * `token_manager` - 多凭据 Token 管理器
    /// * `proxy` - 全局代理配置
    /// * `endpoints` - 端点名 → 实现的注册表（至少包含 `default_endpoint` 对应条目）
    /// * `default_endpoint` - 凭据未显式指定 endpoint 时使用的名称
    pub fn with_proxy(
        token_manager: Arc<MultiTokenManager>,
        proxy: Option<ProxyConfig>,
        endpoints: HashMap<String, Arc<dyn KiroEndpoint>>,
        default_endpoint: String,
    ) -> Self {
        assert!(
            endpoints.contains_key(&default_endpoint),
            "默认端点 {} 未在 endpoints 注册表中",
            default_endpoint
        );
        let tls_backend = token_manager.config().tls_backend;
        // 预热：构建全局代理对应的 Client
        let initial_client =
            build_client(proxy.as_ref(), 720, tls_backend).expect("创建 HTTP 客户端失败");
        let mut cache = HashMap::new();
        cache.insert(proxy.clone(), initial_client);

        Self {
            token_manager,
            global_proxy: proxy,
            client_cache: Mutex::new(cache),
            tls_backend,
            endpoints,
            default_endpoint,
        }
    }

    /// 根据凭据的代理配置获取（或创建并缓存）对应的 reqwest::Client
    fn client_for(&self, credentials: &KiroCredentials) -> anyhow::Result<Client> {
        let effective = credentials.effective_proxy(self.global_proxy.as_ref());
        let mut cache = self.client_cache.lock();
        if let Some(client) = cache.get(&effective) {
            return Ok(client.clone());
        }
        let client = build_client(effective.as_ref(), 720, self.tls_backend)?;
        cache.insert(effective, client.clone());
        Ok(client)
    }

    /// 根据凭据选择 endpoint 实现
    fn endpoint_for(&self, credentials: &KiroCredentials) -> anyhow::Result<Arc<dyn KiroEndpoint>> {
        let name = credentials
            .endpoint
            .as_deref()
            .unwrap_or(&self.default_endpoint);
        self.endpoints
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("未知端点: {}", name))
    }

    /// 发送非流式 API 请求
    ///
    /// 支持多凭据故障转移（见 [`Self::call_api_with_retry`]）
    /// 返回响应及实际使用的凭据 ID（用于按凭据维护缓存指纹表）
    pub async fn call_api(&self, request_body: &str) -> anyhow::Result<ApiCallResult> {
        self.call_api_with_retry(request_body, false).await
    }

    /// 发送流式 API 请求
    ///
    /// 会读取上游首个数据块：上游 2xx 但空流时在返回前重试，避免客户端收到空消息。
    pub async fn call_api_stream(&self, request_body: &str) -> anyhow::Result<ApiCallResult> {
        retry_on_empty_stream(EMPTY_STREAM_MAX_RETRIES, || {
            self.call_api_with_retry(request_body, true)
        })
        .await
    }

    /// 发送 MCP API 请求（WebSearch 等工具调用）
    pub async fn call_mcp(&self, request_body: &str) -> anyhow::Result<reqwest::Response> {
        self.call_mcp_with_retry(request_body).await
    }

    /// 内部方法：带重试逻辑的 MCP API 调用
    async fn call_mcp_with_retry(&self, request_body: &str) -> anyhow::Result<reqwest::Response> {
        let total_credentials = self.token_manager.total_count();
        let max_retries = Self::compute_max_retries(
            total_credentials,
            self.token_manager.available_count_for_model(None),
        );
        let mut last_error: Option<anyhow::Error> = None;
        let mut force_refreshed: HashSet<u64> = HashSet::new();
        let mut failed_ids: Vec<u64> = Vec::new();
        let mut cooldown_waited = Duration::ZERO;
        // 最后一次失败是否为 429：重试耗尽时据此返回 429 而不是 502，保持下游的限流语义。
        let mut last_rate_limited = false;

        for attempt in 0..max_retries {
            last_rate_limited = false;
            if self
                .token_manager
                .all_available_credentials_excluded(None, &failed_ids)
            {
                failed_ids.clear();
            }
            // MCP 调用（WebSearch 等工具）不涉及模型选择，无需按模型过滤凭据
            let acquired = loop {
                match self
                    .token_manager
                    .acquire_context_for_session_excluding(None, None, &failed_ids)
                    .await
                {
                    Ok(c) => break Ok(c),
                    Err(e) => {
                        if let Some(cooling) = e.downcast_ref::<AllCredentialsCoolingDownError>() {
                            if self
                                .wait_for_cooldown_within_budget(
                                    cooling,
                                    &mut cooldown_waited,
                                    "MCP",
                                )
                                .await
                            {
                                continue;
                            }
                            return Err(e);
                        }
                        break Err(e);
                    }
                }
            };
            let ctx = match acquired {
                Ok(c) => c,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };

            let config = self.token_manager.config();
            let machine_id = machine_id::generate_from_credentials(&ctx.credentials, config);

            let endpoint = match self.endpoint_for(&ctx.credentials) {
                Ok(e) => e,
                Err(e) => {
                    last_error = Some(e);
                    // endpoint 解析失败：记为失败，换下一张凭据
                    self.token_manager.report_failure(ctx.id);
                    continue;
                }
            };

            let rctx = RequestContext {
                credentials: &ctx.credentials,
                token: &ctx.token,
                machine_id: &machine_id,
                config,
            };

            let url = endpoint.mcp_url(&rctx);
            let body = endpoint.transform_mcp_body(request_body, &rctx);

            let base = self
                .client_for(&ctx.credentials)?
                .post(&url)
                .body(body)
                .header("content-type", "application/json")
                .header("Connection", "close");
            let request = endpoint.decorate_mcp(base, &rctx);

            let response = match request.send().await {
                Ok(resp) => resp,
                Err(e) => {
                    tracing::warn!(
                        "MCP 请求发送失败（尝试 {}/{}）: {}",
                        attempt + 1,
                        max_retries,
                        e
                    );
                    last_error = Some(e.into());
                    if attempt + 1 < max_retries {
                        sleep(Self::retry_delay(attempt)).await;
                    }
                    continue;
                }
            };

            let status = response.status();
            let retry_after = Self::parse_retry_after(response.headers());

            // 成功响应
            if status.is_success() {
                self.token_manager.report_success(ctx.id);
                return Ok(response);
            }

            // 失败响应
            let body = response.text().await.unwrap_or_default();

            // 402 额度用尽
            if status.as_u16() == 402 && endpoint.is_monthly_request_limit(&body) {
                let has_available = self.token_manager.report_quota_exhausted(ctx.id);
                if !has_available {
                    anyhow::bail!("MCP 请求失败（所有凭据已用尽）: {} {}", status, body);
                }
                last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
                continue;
            }

            // 400 Bad Request
            if status.as_u16() == 400 {
                anyhow::bail!("MCP 请求失败: {} {}", status, body);
            }

            // 401/403 凭据问题
            if matches!(status.as_u16(), 401 | 403) {
                // token 被上游失效：先尝试 force-refresh，每凭据仅一次机会
                if endpoint.is_bearer_token_invalid(&body) && !force_refreshed.contains(&ctx.id) {
                    force_refreshed.insert(ctx.id);
                    tracing::info!("凭据 #{} token 疑似被上游失效，尝试强制刷新", ctx.id);
                    if self
                        .token_manager
                        .force_refresh_token_for(ctx.id)
                        .await
                        .is_ok()
                    {
                        tracing::info!("凭据 #{} token 强制刷新成功，重试请求", ctx.id);
                        continue;
                    }
                    tracing::warn!("凭据 #{} token 强制刷新失败，计入失败", ctx.id);
                }

                let has_available = self.token_manager.report_failure(ctx.id);
                if !has_available {
                    anyhow::bail!("MCP 请求失败（所有凭据已用尽）: {} {}", status, body);
                }
                last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
                continue;
            }

            if status.as_u16() == 429 {
                if let Some(cooldown) = Self::classify_429_cooldown(
                    &body,
                    retry_after,
                    self.default_rate_limit_cooldown(),
                ) {
                    let applied = self
                        .token_manager
                        .set_credential_rate_limit_cooldown(ctx.id, cooldown);
                    tracing::warn!(
                        credential_id = ctx.id,
                        cooldown_secs = applied.as_secs(),
                        retry_after_secs = retry_after.map(|d| d.as_secs()),
                        body = %Self::truncate_for_log(&body),
                        "MCP 请求触发 429，已设置短冷却并切换凭据"
                    );
                } else {
                    tracing::warn!(
                        credential_id = ctx.id,
                        body = %Self::truncate_for_log(&body),
                        "MCP 请求触发 429，不冷却凭据（冷却配置为 0 或容量不足），切换/退避后重试"
                    );
                    if !failed_ids.contains(&ctx.id) {
                        failed_ids.push(ctx.id);
                    }
                    if !self
                        .backoff_after_uncooled_429(
                            None,
                            &failed_ids,
                            attempt,
                            &mut cooldown_waited,
                        )
                        .await
                    {
                        return Err(AllCredentialsCoolingDownError {
                            retry_after_secs: 1,
                        }
                        .into());
                    }
                }
                if !failed_ids.contains(&ctx.id) {
                    failed_ids.push(ctx.id);
                }
                last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
                last_rate_limited = true;
                continue;
            }

            // 瞬态错误
            if status.as_u16() == 408 || status.is_server_error() {
                tracing::warn!(
                    "MCP 请求失败（上游瞬态错误，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
                if attempt + 1 < max_retries {
                    sleep(Self::retry_delay(attempt)).await;
                }
                continue;
            }

            // 其他 4xx
            if status.is_client_error() {
                anyhow::bail!("MCP 请求失败: {} {}", status, body);
            }

            // 兜底
            last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
            if attempt + 1 < max_retries {
                sleep(Self::retry_delay(attempt)).await;
            }
        }

        if last_rate_limited {
            return Err(AllCredentialsCoolingDownError {
                retry_after_secs: 1,
            }
            .into());
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("MCP 请求失败：已达到最大重试次数（{}次）", max_retries)
        }))
    }

    /// 内部方法：带重试逻辑的 API 调用
    ///
    /// 重试策略：
    /// - 每个凭据最多重试 MAX_RETRIES_PER_CREDENTIAL 次
    /// - 常规预算为 `凭据数量 × 每凭据重试次数`
    /// - 至少完整遍历当前可用凭据一轮
    async fn call_api_with_retry(
        &self,
        request_body: &str,
        is_stream: bool,
    ) -> anyhow::Result<ApiCallResult> {
        let total_credentials = self.token_manager.total_count();
        let mut last_error: Option<anyhow::Error> = None;
        let mut force_refreshed: HashSet<u64> = HashSet::new();
        let mut failed_ids: Vec<u64> = Vec::new();
        let mut cooldown_waited = Duration::ZERO;
        // 最后一次失败是否为 429：重试耗尽时据此返回 429 而不是 502，保持下游的限流语义。
        let mut last_rate_limited = false;
        let api_type = if is_stream { "流式" } else { "非流式" };
        // Keep the canonical body: endpoint-specific transformations must run again
        // after stripping history, especially if a later attempt selects another endpoint.
        let mut effective_body: Cow<'_, str> = Cow::Borrowed(request_body);
        let mut stripped_reasoning = false;

        // 尝试从请求体中提取模型信息
        let model = Self::extract_model_from_request(request_body);
        let session_id = Self::extract_session_id_from_request(request_body);
        let max_retries = Self::compute_max_retries(
            total_credentials,
            self.token_manager
                .available_count_for_model(model.as_deref()),
        );

        for attempt in 0..max_retries {
            last_rate_limited = false;
            if self
                .token_manager
                .all_available_credentials_excluded(model.as_deref(), &failed_ids)
            {
                failed_ids.clear();
            }
            // 获取调用上下文（绑定 index、credentials、token）
            // 全凭据冷却时先在预算内等待，避免把短冷却直接以 429 抛给下游网关触发切号。
            let acquired = loop {
                match self
                    .token_manager
                    .acquire_context_for_session_excluding(
                        model.as_deref(),
                        session_id.as_deref(),
                        &failed_ids,
                    )
                    .await
                {
                    Ok(c) => break Ok(c),
                    Err(e) => {
                        if let Some(cooling) = e.downcast_ref::<AllCredentialsCoolingDownError>() {
                            if self
                                .wait_for_cooldown_within_budget(
                                    cooling,
                                    &mut cooldown_waited,
                                    api_type,
                                )
                                .await
                            {
                                continue;
                            }
                            return Err(e);
                        }
                        break Err(e);
                    }
                }
            };
            let ctx = match acquired {
                Ok(c) => c,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };

            let config = self.token_manager.config();
            let machine_id = machine_id::generate_from_credentials(&ctx.credentials, config);

            let endpoint = match self.endpoint_for(&ctx.credentials) {
                Ok(e) => e,
                Err(e) => {
                    last_error = Some(e);
                    self.token_manager.report_failure(ctx.id);
                    continue;
                }
            };

            let rctx = RequestContext {
                credentials: &ctx.credentials,
                token: &ctx.token,
                machine_id: &machine_id,
                config,
            };

            let url = endpoint.api_url(&rctx);
            let body = endpoint.transform_api_body(&effective_body, &rctx);

            let base = self
                .client_for(&ctx.credentials)?
                .post(&url)
                .body(body)
                .header("content-type", "application/json")
                .header("Connection", "close");
            let request = endpoint.decorate_api(base, &rctx);

            let response = match request.send().await {
                Ok(resp) => resp,
                Err(e) => {
                    tracing::warn!(
                        "API 请求发送失败（尝试 {}/{}）: {}",
                        attempt + 1,
                        max_retries,
                        e
                    );
                    // 网络错误通常是上游/链路瞬态问题，不应导致"禁用凭据"或"切换凭据"
                    // （否则一段时间网络抖动会把所有凭据都误禁用，需要重启才能恢复）
                    last_error = Some(e.into());
                    if attempt + 1 < max_retries {
                        sleep(Self::retry_delay(attempt)).await;
                    }
                    continue;
                }
            };

            let status = response.status();
            let retry_after = Self::parse_retry_after(response.headers());

            // 成功响应
            if status.is_success() {
                self.token_manager.report_success(ctx.id);
                return Ok(ApiCallResult {
                    response,
                    credential_id: ctx.id,
                    first_chunk: None,
                });
            }

            // 失败响应：读取 body 用于日志/错误信息
            let body = response.text().await.unwrap_or_default();

            // 402 Payment Required 且额度用尽：禁用凭据并故障转移
            if status.as_u16() == 402 && endpoint.is_monthly_request_limit(&body) {
                tracing::warn!(
                    "API 请求失败（额度已用尽，禁用凭据并切换，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );

                let has_available = self.token_manager.report_quota_exhausted(ctx.id);
                if !failed_ids.contains(&ctx.id) {
                    failed_ids.push(ctx.id);
                }
                if !has_available {
                    anyhow::bail!(
                        "{} API 请求失败（所有凭据已用尽）: {} {}",
                        api_type,
                        status,
                        body
                    );
                }

                last_error = Some(anyhow::anyhow!(
                    "{} API 请求失败: {} {}",
                    api_type,
                    status,
                    body
                ));
                continue;
            }

            // 400 Bad Request - 大部分是请求问题；INVALID_MODEL_ID 是凭据级模型权限问题
            if status.as_u16() == 400 {
                if Self::is_invalid_model_id(&body) {
                    tracing::warn!(
                        "API 请求失败（当前凭据无此模型权限，尝试切换凭据，尝试 {}/{}）: {} {}",
                        attempt + 1,
                        max_retries,
                        status,
                        body
                    );

                    // 本地策略：如果上游返回 INVALID_MODEL_ID，则说明此凭据（模型权限）不满足请求
                    // 只做排除处理，不计入全局凭据故障计数（避免禁用账号）
                    Self::exclude_credential_for_request(&mut failed_ids, ctx.id);
                    tracing::info!(
                        "凭据 #{} 不支持该模型，已加入排除列表，强制切换凭据",
                        ctx.id
                    );

                    last_error = Some(anyhow::anyhow!(
                        "{} API 请求失败: {} {}",
                        api_type,
                        status,
                        body
                    ));
                    continue;
                }
                // Only a recognized history-signature failure can recover by removing
                // history reasoning. This is not a credential failure and must not
                // penalize the account. The retry consumes the existing attempt budget.
                // Empty 2xx retries stay in `retry_on_empty_stream` and are unchanged.
                if !stripped_reasoning
                    && attempt + 1 < max_retries
                    && is_thinking_signature_invalid(&body)
                    && let Some(stripped_body) = strip_history_reasoning_content(&effective_body)
                {
                    effective_body = Cow::Owned(stripped_body);
                    stripped_reasoning = true;
                    last_error = Some(anyhow::anyhow!(
                        "{} API 请求失败: {} {}",
                        api_type,
                        status,
                        body
                    ));
                    tracing::warn!(
                        "上游拒绝历史思考签名，移除 history reasoningContent 后重试一次"
                    );
                    continue;
                }
                anyhow::bail!("{} API 请求失败: {} {}", api_type, status, body);
            }

            // 401/403 - 更可能是凭据/权限问题：计入失败并允许故障转移
            if matches!(status.as_u16(), 401 | 403) {
                tracing::warn!(
                    "API 请求失败（可能为凭据错误，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );

                // token 被上游失效：先尝试 force-refresh，每凭据仅一次机会
                if endpoint.is_bearer_token_invalid(&body) && !force_refreshed.contains(&ctx.id) {
                    force_refreshed.insert(ctx.id);
                    tracing::info!("凭据 #{} token 疑似被上游失效，尝试强制刷新", ctx.id);
                    if self
                        .token_manager
                        .force_refresh_token_for(ctx.id)
                        .await
                        .is_ok()
                    {
                        tracing::info!("凭据 #{} token 强制刷新成功，重试请求", ctx.id);
                        continue;
                    }
                    tracing::warn!("凭据 #{} token 强制刷新失败，计入失败", ctx.id);
                }

                let has_available = self.token_manager.report_failure(ctx.id);
                if !failed_ids.contains(&ctx.id) {
                    failed_ids.push(ctx.id);
                }
                if !has_available {
                    anyhow::bail!(
                        "{} API 请求失败（所有凭据已用尽）: {} {}",
                        api_type,
                        status,
                        body
                    );
                }

                last_error = Some(anyhow::anyhow!(
                    "{} API 请求失败: {} {}",
                    api_type,
                    status,
                    body
                ));
                continue;
            }

            if status.as_u16() == 429 {
                if let Some(cooldown) = Self::classify_429_cooldown(
                    &body,
                    retry_after,
                    self.default_rate_limit_cooldown(),
                ) {
                    let applied = self
                        .token_manager
                        .set_credential_rate_limit_cooldown(ctx.id, cooldown);
                    tracing::warn!(
                        credential_id = ctx.id,
                        cooldown_secs = applied.as_secs(),
                        retry_after_secs = retry_after.map(|d| d.as_secs()),
                        session_hash = %Self::short_session_hash(session_id.as_deref()),
                        body = %Self::truncate_for_log(&body),
                        "{} API 请求触发 429，已设置短冷却并切换凭据",
                        api_type
                    );
                } else {
                    tracing::warn!(
                        credential_id = ctx.id,
                        session_hash = %Self::short_session_hash(session_id.as_deref()),
                        body = %Self::truncate_for_log(&body),
                        "{} API 请求触发 429，不冷却凭据（冷却配置为 0 或容量不足），切换/退避后重试",
                        api_type
                    );
                    if !failed_ids.contains(&ctx.id) {
                        failed_ids.push(ctx.id);
                    }
                    if !self
                        .backoff_after_uncooled_429(
                            model.as_deref(),
                            &failed_ids,
                            attempt,
                            &mut cooldown_waited,
                        )
                        .await
                    {
                        tracing::warn!(
                            waited_ms = cooldown_waited.as_millis() as u64,
                            "{} API 请求：429 重试等待预算已用尽，返回 429",
                            api_type
                        );
                        return Err(AllCredentialsCoolingDownError {
                            retry_after_secs: 1,
                        }
                        .into());
                    }
                }
                last_error = Some(anyhow::anyhow!(
                    "{} API 请求失败: {} {}",
                    api_type,
                    status,
                    body
                ));
                last_rate_limited = true;
                if !failed_ids.contains(&ctx.id) {
                    failed_ids.push(ctx.id);
                }
                continue;
            }

            // 408/5xx - 瞬态上游错误：本轮切换凭据，但不禁用
            if status.as_u16() == 408 || status.is_server_error() {
                tracing::warn!(
                    "API 请求失败（上游瞬态错误，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                last_error = Some(anyhow::anyhow!(
                    "{} API 请求失败: {} {}",
                    api_type,
                    status,
                    body
                ));
                if !failed_ids.contains(&ctx.id) {
                    failed_ids.push(ctx.id);
                }
                if attempt + 1 < max_retries {
                    sleep(Self::retry_delay(attempt)).await;
                }
                continue;
            }

            // 其他 4xx - 通常为请求/配置问题：直接返回，不计入凭据失败
            if status.is_client_error() {
                anyhow::bail!("{} API 请求失败: {} {}", api_type, status, body);
            }

            // 兜底：当作可重试的瞬态错误处理（不切换凭据）
            tracing::warn!(
                "API 请求失败（未知错误，尝试 {}/{}）: {} {}",
                attempt + 1,
                max_retries,
                status,
                body
            );
            last_error = Some(anyhow::anyhow!(
                "{} API 请求失败: {} {}",
                api_type,
                status,
                body
            ));
            if !failed_ids.contains(&ctx.id) {
                failed_ids.push(ctx.id);
            }
            if attempt + 1 < max_retries {
                sleep(Self::retry_delay(attempt)).await;
            }
        }

        // 所有重试都失败
        if last_rate_limited {
            return Err(AllCredentialsCoolingDownError {
                retry_after_secs: 1,
            }
            .into());
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!(
                "{} API 请求失败：已达到最大重试次数（{}次）",
                api_type,
                max_retries
            )
        }))
    }

    /// 从请求体中提取模型信息
    ///
    /// 尝试解析 JSON 请求体，提取 conversationState.currentMessage.userInputMessage.modelId
    fn extract_model_from_request(request_body: &str) -> Option<String> {
        use serde_json::Value;

        let json: Value = serde_json::from_str(request_body).ok()?;

        json.get("conversationState")?
            .get("currentMessage")?
            .get("userInputMessage")?
            .get("modelId")?
            .as_str()
            .map(|s| s.to_string())
    }

    /// 从请求体中提取会话 ID。
    ///
    /// 这里使用转换后的 Kiro `conversationId`，避免重复解析 Anthropic metadata。
    fn extract_session_id_from_request(request_body: &str) -> Option<String> {
        use serde_json::Value;

        let json: Value = serde_json::from_str(request_body).ok()?;

        json.get("conversationState")?
            .get("conversationId")?
            .as_str()
            .map(|s| s.to_string())
    }

    /// 检测是否为「模型 ID 无权限/不可用」类错误。
    ///
    /// Kiro 会用 400 + INVALID_MODEL_ID 表示当前凭据没有该模型权限。这是凭据级能力
    /// 差异，不代表请求体一定无效，因此应给其他凭据一次故障转移机会。
    fn is_invalid_model_id(body: &str) -> bool {
        let lower = body.to_ascii_lowercase();
        lower.contains("invalid_model_id") || lower.contains("invalid model")
    }

    fn exclude_credential_for_request(failed_ids: &mut Vec<u64>, credential_id: u64) {
        if !failed_ids.contains(&credential_id) {
            failed_ids.push(credential_id);
        }
    }

    fn compute_max_retries(total_credentials: usize, available: usize) -> usize {
        let budget = total_credentials.saturating_mul(MAX_RETRIES_PER_CREDENTIAL);
        let floor = available.max(1);
        budget.max(floor).min(MAX_TOTAL_RETRIES.max(floor))
    }

    fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
        let seconds = headers
            .get("retry-after")?
            .to_str()
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        Some(Self::clamp_rate_limit_cooldown(Duration::from_secs(
            seconds,
        )))
    }

    fn clamp_rate_limit_cooldown(duration: Duration) -> Duration {
        duration.clamp(
            Duration::from_secs(MIN_RATE_LIMIT_COOLDOWN_SECS),
            Duration::from_secs(MAX_RATE_LIMIT_COOLDOWN_SECS),
        )
    }

    fn classify_429_cooldown(
        body: &str,
        retry_after: Option<Duration>,
        default_cooldown: Duration,
    ) -> Option<Duration> {
        if Self::is_insufficient_model_capacity(body) {
            return None;
        }
        match retry_after {
            Some(d) => Some(Self::clamp_rate_limit_cooldown(d)),
            // 配置冷却为 0：不冷却凭据，由调用方退避后直接重试
            None if default_cooldown.is_zero() => None,
            None => Some(Self::clamp_rate_limit_cooldown(default_cooldown)),
        }
    }

    /// 429 没有设置冷却（冷却配置为 0 或容量不足类 429）后的重试节奏。
    ///
    /// 还有本轮没试过的凭据时立即切换；全部试过后按指数退避等待再重试，等待时间计入
    /// 单请求等待预算。返回 false 表示预算已用尽，调用方应把 429 交给下游。
    async fn backoff_after_uncooled_429(
        &self,
        model: Option<&str>,
        failed_ids: &[u64],
        attempt: usize,
        waited: &mut Duration,
    ) -> bool {
        if !self
            .token_manager
            .all_available_credentials_excluded(model, failed_ids)
        {
            return true;
        }
        let delay = Self::retry_delay(attempt);
        let Some(delay) = Self::next_backoff_wait(delay, *waited, self.rate_limit_wait_budget())
        else {
            return false;
        };
        sleep(delay).await;
        *waited += delay;
        true
    }

    /// 退避等待是否仍在单请求预算内。
    fn next_backoff_wait(delay: Duration, waited: Duration, budget: Duration) -> Option<Duration> {
        if budget.is_zero() || waited.saturating_add(delay) > budget {
            return None;
        }
        Some(delay)
    }

    /// 上游 429 未带 Retry-After 时使用的冷却时长（来自配置）。
    fn default_rate_limit_cooldown(&self) -> Duration {
        Duration::from_secs(self.token_manager.config().rate_limit_cooldown_secs)
    }

    /// 单请求内等待全凭据冷却的总预算（来自配置，上限 60 秒）。
    fn rate_limit_wait_budget(&self) -> Duration {
        Duration::from_secs(
            self.token_manager
                .config()
                .rate_limit_wait_budget_secs
                .min(MAX_RATE_LIMIT_WAIT_BUDGET_SECS),
        )
    }

    /// 计算本次应等待多久再重新获取凭据；超出预算时返回 None，调用方应把 429 交给下游。
    ///
    /// `retry_after_secs` 是最早一张凭据结束冷却的剩余秒数（向上取整）。
    fn next_cooldown_wait(
        retry_after_secs: u64,
        waited: Duration,
        budget: Duration,
    ) -> Option<Duration> {
        let wait = Duration::from_secs(retry_after_secs.max(1));
        if budget.is_zero() || waited.saturating_add(wait) > budget {
            return None;
        }
        Some(wait)
    }

    /// 在预算内等待全凭据冷却结束。返回 true 表示已等待，调用方应重新获取凭据。
    async fn wait_for_cooldown_within_budget(
        &self,
        cooling: &AllCredentialsCoolingDownError,
        waited: &mut Duration,
        kind: &str,
    ) -> bool {
        let budget = self.rate_limit_wait_budget();
        let Some(wait) = Self::next_cooldown_wait(cooling.retry_after_secs, *waited, budget) else {
            tracing::warn!(
                retry_after_secs = cooling.retry_after_secs,
                waited_ms = waited.as_millis() as u64,
                budget_secs = budget.as_secs(),
                "{} 请求：所有凭据冷却且等待预算已用尽，返回 429",
                kind
            );
            return false;
        };
        let jitter = Duration::from_millis(fastrand::u64(0..=RATE_LIMIT_WAIT_JITTER_MAX_MS));
        tracing::info!(
            retry_after_secs = cooling.retry_after_secs,
            waited_ms = waited.as_millis() as u64,
            budget_secs = budget.as_secs(),
            "{} 请求：所有凭据冷却，请求内等待后重试",
            kind
        );
        sleep(wait + jitter).await;
        *waited += wait + jitter;
        true
    }

    /// 会话 ID 的短哈希，仅用于日志关联同一会话的 429，不输出原始 ID。
    fn short_session_hash(session_id: Option<&str>) -> String {
        use sha2::{Digest, Sha256};
        match session_id {
            Some(id) if !id.is_empty() => {
                let digest = Sha256::digest(id.as_bytes());
                digest[..4].iter().map(|b| format!("{:02x}", b)).collect()
            }
            _ => "-".to_string(),
        }
    }

    fn truncate_for_log(body: &str) -> String {
        let mut chars = body.chars();
        let head: String = chars.by_ref().take(RATE_LIMIT_LOG_BODY_MAX_CHARS).collect();
        if chars.next().is_some() {
            format!("{}…", head)
        } else {
            head
        }
    }

    fn is_insufficient_model_capacity(body: &str) -> bool {
        let matches = |value: &str| {
            value
                .to_ascii_uppercase()
                .contains("INSUFFICIENT_MODEL_CAPACITY")
        };
        if matches(body) {
            return true;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
            return false;
        };
        value
            .get("reason")
            .and_then(|value| value.as_str())
            .is_some_and(matches)
            || value
                .pointer("/error/reason")
                .and_then(|value| value.as_str())
                .is_some_and(matches)
    }

    fn retry_delay(attempt: usize) -> Duration {
        // 指数退避 + 少量抖动，避免上游抖动时放大故障
        const BASE_MS: u64 = 200;
        const MAX_MS: u64 = 2_000;
        let exp = BASE_MS.saturating_mul(2u64.saturating_pow(attempt.min(6) as u32));
        let backoff = exp.min(MAX_MS);
        let jitter_max = (backoff / 4).max(1);
        let jitter = fastrand::u64(0..=jitter_max);
        Duration::from_millis(backoff.saturating_add(jitter))
    }
}

/// Match an explicit upstream error code, not arbitrary words in an error message.
/// A generic invalid signature may refer to authentication and must not mutate history.
fn is_thinking_signature_invalid(body: &str) -> bool {
    const CODE: &str = "THINKING_SIGNATURE_INVALID";
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.trim() == CODE;
    };
    ["reason", "code", "__type"]
        .iter()
        .any(|key| value.get(key).and_then(|v| v.as_str()) == Some(CODE))
}

/// Remove only native reasoning from history assistant messages. Preserve current
/// input, effort, tools, routing metadata and all other history fields unchanged.
fn strip_history_reasoning_content(request_body: &str) -> Option<String> {
    let mut value: serde_json::Value = serde_json::from_str(request_body).ok()?;
    let history = value
        .get_mut("conversationState")?
        .get_mut("history")?
        .as_array_mut()?;
    let mut changed = false;
    for message in history {
        if let Some(assistant) = message
            .get_mut("assistantResponseMessage")
            .and_then(|value| value.as_object_mut())
        {
            changed |= assistant.remove("reasoningContent").is_some();
        }
    }
    changed
        .then(|| serde_json::to_string(&value).ok())
        .flatten()
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_session_id_from_request() {
        let body = r#"{"conversationState":{"conversationId":"conv-123"}}"#;

        assert_eq!(
            KiroProvider::extract_session_id_from_request(body),
            Some("conv-123".to_string())
        );
    }

    #[test]
    fn test_extract_session_id_from_request_missing_or_invalid() {
        assert_eq!(
            KiroProvider::extract_session_id_from_request(r#"{"conversationState":{}}"#),
            None
        );
        assert_eq!(
            KiroProvider::extract_session_id_from_request("not-json"),
            None
        );
    }

    #[test]
    fn test_is_invalid_model_id_detects_reason_and_message() {
        assert!(KiroProvider::is_invalid_model_id(
            r#"{"message":"Model access denied","reason":"INVALID_MODEL_ID"}"#
        ));
        assert!(KiroProvider::is_invalid_model_id(
            r#"{"error":{"message":"Invalid model: claude-sonnet-4"}}"#
        ));
        assert!(KiroProvider::is_invalid_model_id(
            r#"{"message":"invalid MODEL for this credential"}"#
        ));
        assert!(!KiroProvider::is_invalid_model_id(
            r#"{"message":"Improperly formed request","reason":"BAD_REQUEST"}"#
        ));
    }

    #[test]
    fn test_compute_max_retries_covers_every_available_credential() {
        assert_eq!(KiroProvider::compute_max_retries(1, 1), 3);
        assert!(KiroProvider::compute_max_retries(10, 10) >= 10);
        assert!(KiroProvider::compute_max_retries(50, 50) >= 50);
        assert!(KiroProvider::compute_max_retries(100, 100) >= 100);
        assert!(KiroProvider::compute_max_retries(20, 7) >= 7);
    }

    #[test]
    fn test_truncate_for_log() {
        assert_eq!(KiroProvider::truncate_for_log("short"), "short");
        let long = "限".repeat(RATE_LIMIT_LOG_BODY_MAX_CHARS + 5);
        let out = KiroProvider::truncate_for_log(&long);
        assert_eq!(out.chars().count(), RATE_LIMIT_LOG_BODY_MAX_CHARS + 1);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn test_classify_429_cooldown_and_capacity_exception() {
        const D5: Duration = Duration::from_secs(5);
        assert_eq!(
            KiroProvider::classify_429_cooldown(r#"{"reason":"RATE_LIMIT_EXCEEDED"}"#, None, D5),
            Some(Duration::from_secs(5))
        );
        // 上游给的 Retry-After 比默认值短时按上游来，不再被抬到 60 秒
        assert_eq!(
            KiroProvider::classify_429_cooldown("rate limited", Some(Duration::from_secs(3)), D5),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            KiroProvider::classify_429_cooldown("rate limited", Some(Duration::from_secs(0)), D5),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            KiroProvider::classify_429_cooldown(
                r#"{"message":"temporary limits due to suspicious activity","reason":null}"#,
                Some(Duration::from_secs(90)),
                D5,
            ),
            Some(Duration::from_secs(90))
        );
        assert_eq!(
            KiroProvider::classify_429_cooldown(
                r#"{"reason":"INSUFFICIENT_MODEL_CAPACITY"}"#,
                Some(Duration::from_secs(90)),
                D5,
            ),
            None
        );
        assert_eq!(
            KiroProvider::classify_429_cooldown("rate limited", Some(Duration::from_secs(999)), D5),
            Some(Duration::from_secs(300))
        );
    }

    #[test]
    fn classify_429_cooldown_uses_configured_default_and_clamps_it() {
        assert_eq!(
            KiroProvider::classify_429_cooldown("rate limited", None, Duration::from_secs(3)),
            Some(Duration::from_secs(3))
        );
        // 冷却配置为 0：不冷却，交给退避重试
        assert_eq!(
            KiroProvider::classify_429_cooldown("rate limited", None, Duration::ZERO),
            None
        );
        // 上游显式给了 Retry-After 时仍然遵守
        assert_eq!(
            KiroProvider::classify_429_cooldown(
                "rate limited",
                Some(Duration::from_secs(3)),
                Duration::ZERO
            ),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            KiroProvider::classify_429_cooldown("rate limited", None, Duration::from_secs(9999)),
            Some(Duration::from_secs(300))
        );
    }

    #[test]
    fn next_cooldown_wait_respects_budget() {
        let budget = Duration::from_secs(10);
        // 首次等待在预算内
        assert_eq!(
            KiroProvider::next_cooldown_wait(5, Duration::ZERO, budget),
            Some(Duration::from_secs(5))
        );
        // 恰好用满预算仍允许
        assert_eq!(
            KiroProvider::next_cooldown_wait(5, Duration::from_secs(5), budget),
            Some(Duration::from_secs(5))
        );
        // 超出预算：交给下游 429
        assert_eq!(
            KiroProvider::next_cooldown_wait(5, Duration::from_millis(5_300), budget),
            None
        );
        assert_eq!(
            KiroProvider::next_cooldown_wait(11, Duration::ZERO, budget),
            None
        );
        // 0 秒按 1 秒等待，避免忙等
        assert_eq!(
            KiroProvider::next_cooldown_wait(0, Duration::ZERO, budget),
            Some(Duration::from_secs(1))
        );
        // 预算为 0：保持旧行为，立即返回 429
        assert_eq!(
            KiroProvider::next_cooldown_wait(1, Duration::ZERO, Duration::ZERO),
            None
        );
    }

    #[test]
    fn next_backoff_wait_respects_budget() {
        let budget = Duration::from_secs(10);
        assert_eq!(
            KiroProvider::next_backoff_wait(Duration::from_millis(800), Duration::ZERO, budget),
            Some(Duration::from_millis(800))
        );
        assert_eq!(
            KiroProvider::next_backoff_wait(
                Duration::from_secs(2),
                Duration::from_millis(8_500),
                budget
            ),
            None
        );
        // 预算为 0：不退避，立即把 429 交给下游
        assert_eq!(
            KiroProvider::next_backoff_wait(
                Duration::from_millis(200),
                Duration::ZERO,
                Duration::ZERO
            ),
            None
        );
    }

    #[test]
    fn short_session_hash_hides_raw_id() {
        let id = "8b0c1d2e-0000-4000-8000-123456789abc";
        let hash = KiroProvider::short_session_hash(Some(id));
        assert_eq!(hash.len(), 8);
        assert!(!id.contains(&hash));
        assert_eq!(hash, KiroProvider::short_session_hash(Some(id)));
        assert_eq!(KiroProvider::short_session_hash(None), "-");
        assert_eq!(KiroProvider::short_session_hash(Some("")), "-");
    }

    #[test]
    fn metering_recorder_commits_latest_value_once() {
        let mut credential = KiroCredentials::default();
        credential.id = Some(1);
        let manager = Arc::new(
            MultiTokenManager::new(
                crate::model::config::Config::default(),
                vec![credential],
                None,
                None,
                false,
            )
            .unwrap(),
        );
        let recorder = MeteringRecorder {
            token_manager: manager.clone(),
            credential_id: 1,
            latest_credits: Arc::new(Mutex::new(None)),
            committed: Arc::new(AtomicBool::new(false)),
        };
        recorder.observe(Some(1.25));
        recorder.observe(Some(1.5));
        recorder.commit();
        recorder.commit();

        let entry = manager.snapshot().entries.into_iter().next().unwrap();
        assert_eq!(entry.metered_credits, 1.5);
        assert_eq!(entry.metered_request_count, 1);
    }

    #[tokio::test]
    async fn test_invalid_model_id_excludes_credential_without_health_change() {
        let mut first = KiroCredentials::default();
        first.id = Some(310);
        first.access_token = Some("token-310".to_string());
        first.expires_at = Some("2999-01-01T00:00:00Z".to_string());

        let mut second = KiroCredentials::default();
        second.id = Some(311);
        second.access_token = Some("token-311".to_string());
        second.expires_at = Some("2999-01-01T00:00:00Z".to_string());

        let manager = MultiTokenManager::new(
            crate::model::config::Config::default(),
            vec![first, second],
            None,
            None,
            false,
        )
        .unwrap();
        let before = manager.snapshot();

        // 模拟凭据 #310 收到 INVALID_MODEL_ID：只排除本次请求，不能更新全局健康状态。
        let mut failed_ids = Vec::new();
        KiroProvider::exclude_credential_for_request(&mut failed_ids, 310);
        KiroProvider::exclude_credential_for_request(&mut failed_ids, 310);

        let next = manager
            .acquire_context_for_session_excluding(
                Some("claude-opus-5-5"),
                Some("session-a"),
                &failed_ids,
            )
            .await
            .unwrap();
        assert_eq!(failed_ids, vec![310]);
        assert_eq!(next.id, 311);

        let after = manager.snapshot();
        let before_310 = before.entries.iter().find(|entry| entry.id == 310).unwrap();
        let after_310 = after.entries.iter().find(|entry| entry.id == 310).unwrap();
        assert_eq!(after_310.failure_count, before_310.failure_count);
        assert_eq!(after_310.disabled, before_310.disabled);
        assert_eq!(after_310.disabled_reason, before_310.disabled_reason);
    }

    fn fake_result(body: &'static [u8], id: u64) -> ApiCallResult {
        let response =
            reqwest::Response::from(http::Response::new(bytes::Bytes::from_static(body)));
        ApiCallResult {
            response,
            credential_id: id,
            first_chunk: None,
        }
    }

    #[tokio::test]
    async fn empty_stream_is_retried_and_first_chunk_is_replayed() {
        use futures::StreamExt;
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result = retry_on_empty_stream(2, || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(if n == 0 {
                    fake_result(b"", 7)
                } else {
                    fake_result(b"hello", 7)
                })
            }
        })
        .await
        .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(result.credential_id, 7);
        let body: Vec<u8> = result
            .into_body_stream()
            .map(|c| c.unwrap().to_vec())
            .concat()
            .await;
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn empty_stream_exhausted_returns_error_without_touching_credential_health() {
        let credential = KiroCredentials {
            id: Some(401),
            access_token: Some("t".to_string()),
            expires_at: Some("2999-01-01T00:00:00Z".to_string()),
            ..Default::default()
        };
        let manager = MultiTokenManager::new(
            crate::model::config::Config::default(),
            vec![credential],
            None,
            None,
            false,
        )
        .unwrap();
        let before = manager.snapshot().entries.into_iter().next().unwrap();

        let calls = std::sync::atomic::AtomicUsize::new(0);
        let err = retry_on_empty_stream(2, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(fake_result(b"", 401)) }
        })
        .await
        .err()
        .expect("should fail after exhausting retries");

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(err.to_string().contains("空流"));
        let after = manager.snapshot().entries.into_iter().next().unwrap();
        assert_eq!(after.failure_count, before.failure_count);
        assert_eq!(after.disabled, before.disabled);
    }

    #[tokio::test]
    async fn upstream_error_during_probe_retry_is_propagated_immediately() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let err = retry_on_empty_stream(2, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err(anyhow::anyhow!("boom")) }
        })
        .await
        .err()
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(err.to_string(), "boom");
    }
}

#[cfg(test)]
mod history_reasoning_retry_tests {
    use super::*;
    use crate::kiro::endpoint::{KiroEndpoint, RequestContext};
    use axum::{Router, body::Bytes, http::StatusCode};
    use serde_json::{Value, json};

    fn request_body() -> Value {
        json!({
            "conversationState": {
                "conversationId": "test-reasoning-session",
                "currentMessage": {"userInputMessage": {"content": "continue", "modelId": "claude-opus-5.5"}},
                "history": [
                    {"userInputMessage": {"content": "hello", "reasoningContent": "untouched"}},
                    {"assistantResponseMessage": {"content": "answer", "toolUses": [{"toolUseId": "tool-1"}], "reasoningContent": {"reasoningText": {"text": "private", "signature": "old"}}}},
                    {"assistantResponseMessage": {"content": " ", "reasoningContent": {"redactedContent": "sealed"}}}
                ]
            },
            "additionalModelRequestFields": {"output_config": {"effort": "high"}},
            "profileArn": "original-profile"
        })
    }

    #[test]
    fn detection_requires_explicit_thinking_signature_code() {
        for body in [
            r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#,
            r#"{"code":"THINKING_SIGNATURE_INVALID"}"#,
            r#"{"__type":"THINKING_SIGNATURE_INVALID"}"#,
            "THINKING_SIGNATURE_INVALID",
        ] {
            assert!(is_thinking_signature_invalid(body), "{body}");
        }
        for body in [
            r#"{"reason":"INVALID_SIGNATURE"}"#,
            r#"{"message":"Invalid signature while thinking"}"#,
            r#"{"reason":"NOT_THINKING_SIGNATURE_INVALID"}"#,
            r#"{"reason":"CONTENT_LENGTH_EXCEEDS_THRESHOLD"}"#,
            r#"{"reason":"CONTENT_FILTERED"}"#,
            "malformed THINKING_SIGNATURE_INVALID body",
            "{}",
        ] {
            assert!(!is_thinking_signature_invalid(body), "{body}");
        }
    }

    #[test]
    fn stripping_is_history_only_and_idempotent() {
        let original = request_body();
        let stripped = strip_history_reasoning_content(&original.to_string()).unwrap();
        let actual: Value = serde_json::from_str(&stripped).unwrap();
        let mut expected = original;
        for index in [1, 2] {
            expected["conversationState"]["history"][index]["assistantResponseMessage"]
                .as_object_mut()
                .unwrap()
                .remove("reasoningContent");
        }
        assert_eq!(actual, expected);
        assert!(strip_history_reasoning_content(&stripped).is_none());
    }

    #[test]
    fn stripping_does_not_retry_when_no_history_reasoning_exists() {
        for body in [
            "invalid",
            "{}",
            r#"{"conversationState":{"history":[]}}"#,
            r#"{"conversationState":{"history":[{"userInputMessage":{"reasoningContent":"keep"}}]}}"#,
        ] {
            assert!(strip_history_reasoning_content(body).is_none());
        }
    }

    struct Endpoint(String);
    impl KiroEndpoint for Endpoint {
        fn name(&self) -> &'static str {
            "signature-test"
        }
        fn api_url(&self, _: &RequestContext<'_>) -> String {
            self.0.clone()
        }
        fn mcp_url(&self, _: &RequestContext<'_>) -> String {
            self.0.clone()
        }
        fn decorate_api(
            &self,
            request: reqwest::RequestBuilder,
            _: &RequestContext<'_>,
        ) -> reqwest::RequestBuilder {
            request
        }
        fn decorate_mcp(
            &self,
            request: reqwest::RequestBuilder,
            _: &RequestContext<'_>,
        ) -> reqwest::RequestBuilder {
            request
        }
        fn transform_api_body(&self, body: &str, _: &RequestContext<'_>) -> String {
            let mut value: Value = serde_json::from_str(body).unwrap();
            // Endpoint adaptation must run on the canonical body on every hop.
            assert!(value.get("endpointTransformed").is_none());
            value["endpointTransformed"] = json!(true);
            value.to_string()
        }
    }

    async fn execute_case(
        is_stream: bool,
        second_success: bool,
        first_error: &str,
        include_reasoning: bool,
    ) -> (bool, Vec<Value>, u32, bool) {
        let requests = Arc::new(Mutex::new(Vec::<Value>::new()));
        let recorded = requests.clone();
        let first_error = first_error.to_owned();
        let app = Router::new().fallback(move |body: Bytes| {
            let recorded = recorded.clone();
            let first_error = first_error.clone();
            async move {
                let mut records = recorded.lock();
                records.push(serde_json::from_slice(&body).unwrap());
                if records.len() > 1 && second_success {
                    (StatusCode::OK, "ok".to_string())
                } else {
                    (StatusCode::BAD_REQUEST, first_error)
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let credentials = KiroCredentials {
            id: Some(1),
            auth_method: Some("api_key".into()),
            kiro_api_key: Some("ksk_offline_signature_test".into()),
            ..Default::default()
        };
        let manager = Arc::new(
            MultiTokenManager::new(
                crate::model::config::Config::default(),
                vec![credentials],
                None,
                None,
                false,
            )
            .unwrap(),
        );
        let before = manager.snapshot().entries.into_iter().next().unwrap();
        let endpoints = HashMap::from([(
            "signature-test".to_string(),
            Arc::new(Endpoint(url)) as Arc<dyn KiroEndpoint>,
        )]);
        let provider =
            KiroProvider::with_proxy(manager.clone(), None, endpoints, "signature-test".into());
        let mut request = request_body().to_string();
        if !include_reasoning {
            request = strip_history_reasoning_content(&request).unwrap();
        }
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            if is_stream {
                provider.call_api_stream(&request).await
            } else {
                provider.call_api(&request).await
            }
        })
        .await
        .expect("signature retry must finish within 5s");
        let success = result.is_ok();
        drop(result);
        server.abort();
        let bodies = requests.lock().clone();
        let after = manager.snapshot().entries.into_iter().next().unwrap();
        assert_eq!(
            after.failure_count, before.failure_count,
            "signature retry must not penalize the credential"
        );
        assert_eq!(after.disabled, before.disabled);
        (success, bodies, after.failure_count, after.disabled)
    }

    #[tokio::test]
    async fn signature_failure_retries_stripped_body_for_both_response_modes() {
        for stream in [false, true] {
            let (ok, requests, _, _) = execute_case(
                stream,
                true,
                r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#,
                true,
            )
            .await;
            assert!(ok);
            assert_eq!(requests.len(), 2);
            let expected: Value = serde_json::from_str(
                &strip_history_reasoning_content(&requests[0].to_string()).unwrap(),
            )
            .unwrap();
            assert_eq!(requests[1], expected);
            assert!(requests[0].to_string().contains("reasoningContent"));
            assert!(
                !requests[1]["conversationState"]["history"][1]["assistantResponseMessage"]
                    .get("reasoningContent")
                    .is_some()
            );
            assert_eq!(
                requests[1]["conversationState"]["history"][0]["userInputMessage"]["reasoningContent"],
                "untouched"
            );
            assert_eq!(requests[1]["profileArn"], "original-profile");
            assert_eq!(
                requests[1]["additionalModelRequestFields"]["output_config"]["effort"],
                "high"
            );
        }
    }

    #[tokio::test]
    async fn repeated_signature_failure_is_not_retried_indefinitely() {
        let (ok, requests, failure_count, disabled) = execute_case(
            false,
            false,
            r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#,
            true,
        )
        .await;
        assert!(!ok);
        assert_eq!(requests.len(), 2);
        assert_eq!(failure_count, 0);
        assert!(!disabled);
    }

    #[tokio::test]
    async fn unrelated_400_and_missing_reasoning_are_not_retried() {
        for (error, has_reasoning) in [
            (r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#, false),
            (r#"{"reason":"CONTENT_LENGTH_EXCEEDS_THRESHOLD"}"#, true),
            (r#"{"message":"Invalid signature while thinking"}"#, true),
            (r#"{"reason":"CONTENT_FILTERED"}"#, true),
        ] {
            let (ok, requests, _, _) = execute_case(false, true, error, has_reasoning).await;
            assert!(!ok, "{error}");
            assert_eq!(requests.len(), 1, "{error}");
        }
    }
}
