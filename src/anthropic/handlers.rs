//! Anthropic API Handler 函数

use std::convert::Infallible;

use crate::capture::CaptureSession;
use crate::kiro::model::events::Event;
use crate::kiro::model::requests::kiro::KiroRequest;
use crate::kiro::parser::decoder::EventStreamDecoder;
use crate::kiro::token_manager::AllCredentialsCoolingDownError;
use crate::token;
use anyhow::Error;
use axum::{
    Json as JsonExtractor,
    body::Body,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use bytes::Bytes;
use futures::{Stream, StreamExt, stream};
use serde_json::json;
use std::time::Duration;
use tokio::time::interval;
use uuid::Uuid;

use super::cache_tracker::{
    CacheContext, PromptCacheRequestStats, PromptCacheUsage, build_usage_json_with_observation,
    inspect_claude_cache_markers,
};
use super::converter::{ConversionError, convert_request};
use super::middleware::AppState;
use super::stream::{BufferedStreamContext, SseEvent, StreamContext};
use super::types::{
    CountTokensRequest, CountTokensResponse, ErrorResponse, MessagesRequest, Model, ModelsResponse,
    OutputConfig, Thinking,
};
use super::websearch;

/// 将 KiroProvider 错误映射为 HTTP 响应
fn map_provider_error(err: Error) -> Response {
    if let Some(cooling) = err.downcast_ref::<AllCredentialsCoolingDownError>() {
        let retry_after = cooling.retry_after_secs.max(1);
        tracing::warn!(
            error = %err,
            retry_after_secs = retry_after,
            "所有凭据临时冷却，返回 429 + Retry-After"
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after.to_string())],
            Json(ErrorResponse::new(
                "rate_limit_error",
                format!(
                    "All credentials are temporarily cooling down. Retry after {}s.",
                    retry_after
                ),
            )),
        )
            .into_response();
    }

    let err_str = err.to_string();

    // 上下文窗口满了（对话历史累积超出模型上下文窗口限制）
    if err_str.contains("CONTENT_LENGTH_EXCEEDS_THRESHOLD") {
        tracing::warn!(error = %err, "上游拒绝请求：上下文窗口已满（不应重试）");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new(
                "invalid_request_error",
                "Context window is full. Reduce conversation history, system prompt, or tools.",
            )),
        )
            .into_response();
    }

    // 单次输入太长（请求体本身超出上游限制）
    if err_str.contains("Input is too long") {
        tracing::warn!(error = %err, "上游拒绝请求：输入过长（不应重试）");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new(
                "invalid_request_error",
                "Input is too long. Reduce the size of your messages.",
            )),
        )
            .into_response();
    }
    tracing::error!("Kiro API 调用失败: {}", err);
    (
        StatusCode::BAD_GATEWAY,
        Json(ErrorResponse::new(
            "api_error",
            format!("上游 API 调用失败: {}", err),
        )),
    )
        .into_response()
}

/// GET /v1/models
///
/// 返回可用的模型列表
pub async fn get_models() -> impl IntoResponse {
    tracing::info!("Received GET /v1/models request");

    let models = vec![
        Model {
            id: "claude-fable-5-1".to_string(),
            object: "model".to_string(),
            created: 1756684800, // Sep 1, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Fable 5.1".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-fable-5-1-thinking".to_string(),
            object: "model".to_string(),
            created: 1756684800, // Sep 1, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Fable 5.1 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-opus-5-5".to_string(),
            object: "model".to_string(),
            created: 1790035200, // Sep 22, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 5.5".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-opus-5-5-thinking".to_string(),
            object: "model".to_string(),
            created: 1790035200, // Sep 22, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 5.5 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-opus-5".to_string(),
            object: "model".to_string(),
            created: 1782777600, // Jun 30, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 5".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-opus-5-thinking".to_string(),
            object: "model".to_string(),
            created: 1782777600, // Jun 30, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 5 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-sonnet-5-5".to_string(),
            object: "model".to_string(),
            created: 1790553600, // Sep 28, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 5.5".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-sonnet-5-5-thinking".to_string(),
            object: "model".to_string(),
            created: 1790553600, // Sep 28, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 5.5 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-sonnet-5".to_string(),
            object: "model".to_string(),
            created: 1782777600, // Jun 30, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 5".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-sonnet-5-thinking".to_string(),
            object: "model".to_string(),
            created: 1782777600, // Jun 30, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 5 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-opus-4-8".to_string(),
            object: "model".to_string(),
            created: 1779897600, // May 28, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.8".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-opus-4-8-thinking".to_string(),
            object: "model".to_string(),
            created: 1779897600, // May 28, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.8 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 128_000,
        },
        Model {
            id: "claude-opus-4-7".to_string(),
            object: "model".to_string(),
            created: 1776276000, // Apr 16, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.7".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-opus-4-7-thinking".to_string(),
            object: "model".to_string(),
            created: 1776276000, // Apr 16, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.7 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-opus-4-6".to_string(),
            object: "model".to_string(),
            created: 1770163200, // Feb 4, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.6".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-opus-4-6-thinking".to_string(),
            object: "model".to_string(),
            created: 1770163200, // Feb 4, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.6 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-sonnet-4-6".to_string(),
            object: "model".to_string(),
            created: 1771286400, // Feb 17, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 4.6".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-sonnet-4-6-thinking".to_string(),
            object: "model".to_string(),
            created: 1771286400, // Feb 17, 2026
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 4.6 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-opus-4-5-20251101".to_string(),
            object: "model".to_string(),
            created: 1763942400, // Nov 24, 2025
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.5".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-opus-4-5-20251101-thinking".to_string(),
            object: "model".to_string(),
            created: 1763942400, // Nov 24, 2025
            owned_by: "anthropic".to_string(),
            display_name: "Claude Opus 4.5 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-sonnet-4-5-20250929".to_string(),
            object: "model".to_string(),
            created: 1759104000, // Sep 29, 2025
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 4.5".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-sonnet-4-5-20250929-thinking".to_string(),
            object: "model".to_string(),
            created: 1759104000, // Sep 29, 2025
            owned_by: "anthropic".to_string(),
            display_name: "Claude Sonnet 4.5 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-haiku-4-5-20251001".to_string(),
            object: "model".to_string(),
            created: 1760486400, // Oct 15, 2025
            owned_by: "anthropic".to_string(),
            display_name: "Claude Haiku 4.5".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
        Model {
            id: "claude-haiku-4-5-20251001-thinking".to_string(),
            object: "model".to_string(),
            created: 1760486400, // Oct 15, 2025
            owned_by: "anthropic".to_string(),
            display_name: "Claude Haiku 4.5 (Thinking)".to_string(),
            model_type: "chat".to_string(),
            max_tokens: 64000,
        },
    ];

    Json(ModelsResponse {
        object: "list".to_string(),
        data: models,
    })
}

/// POST /v1/messages
///
/// 创建消息（对话）
pub async fn post_messages(
    State(state): State<AppState>,
    JsonExtractor(mut payload): JsonExtractor<MessagesRequest>,
) -> Response {
    tracing::info!(
        model = %payload.model,
        max_tokens = %payload.max_tokens,
        stream = %payload.stream,
        message_count = %payload.messages.len(),
        "Received POST /v1/messages request"
    );
    // 检查 KiroProvider 是否可用
    let provider = match &state.kiro_provider {
        Some(p) => p.clone(),
        None => {
            tracing::error!("KiroProvider 未配置");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse::new(
                    "service_unavailable",
                    "Kiro API provider not configured",
                )),
            )
                .into_response();
        }
    };

    // 检测模型名是否包含 "thinking" 后缀，若包含则覆写 thinking 配置
    override_thinking_from_model_name(&mut payload);

    // 检查是否为 WebSearch 请求
    if websearch::has_web_search_tool(&payload) {
        tracing::info!("检测到 WebSearch 工具，路由到 WebSearch 处理");

        // 估算输入 tokens
        let input_tokens = token::count_all_tokens(
            payload.model.clone(),
            payload.system.clone(),
            payload.messages.clone(),
            payload.tools.clone(),
        ) as i32;

        return websearch::handle_websearch_request(provider, &payload, input_tokens).await;
    }

    // 转换请求
    let conversion_result = match convert_request(&payload) {
        Ok(result) => result,
        Err(e) => {
            let (error_type, message) = match &e {
                ConversionError::UnsupportedModel(model) => {
                    ("invalid_request_error", format!("模型不支持: {}", model))
                }
                ConversionError::EmptyMessages => {
                    ("invalid_request_error", "消息列表为空".to_string())
                }
            };
            tracing::warn!("请求转换失败: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse::new(error_type, message)),
            )
                .into_response();
        }
    };

    // 构建 Kiro 请求（profile_arn 由 provider 层根据实际凭据注入）
    let kiro_request = KiroRequest {
        conversation_state: conversion_result.conversation_state,
        profile_arn: None,
        additional_model_request_fields: conversion_result.additional_model_request_fields,
    };

    let request_body = match serde_json::to_string(&kiro_request) {
        Ok(body) => body,
        Err(e) => {
            tracing::error!("序列化请求失败: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse::new(
                    "internal_error",
                    format!("序列化请求失败: {}", e),
                )),
            )
                .into_response();
        }
    };

    tracing::debug!("Kiro request body: {}", request_body);

    // 估算输入 tokens
    let input_tokens = token::count_all_tokens(
        payload.model.clone(),
        payload.system.clone(),
        payload.messages.clone(),
        payload.tools.clone(),
    ) as i32;
    let cache_request_stats = inspect_claude_cache_markers(&payload);

    // 构建缓存画像（请求无 cache_control 断点时为 None，usage 不附加 cache 字段）
    let cache_context = state
        .cache_tracker
        .build_claude_profile(&payload)
        .map(|mut profile| {
            profile.raise_total_input_tokens(input_tokens);
            CacheContext {
                tracker: state.cache_tracker.clone(),
                profile: std::sync::Arc::new(profile),
            }
        });

    // 检查是否启用了thinking
    let thinking_enabled = payload
        .thinking
        .as_ref()
        .map(|t| t.is_enabled())
        .unwrap_or(false);

    let tool_name_map = conversion_result.tool_name_map;
    let capture = CaptureSession::new(&request_body, &payload.model, payload.stream);

    if payload.stream {
        // 流式响应
        handle_stream_request(
            provider,
            &request_body,
            &payload.model,
            input_tokens,
            thinking_enabled,
            tool_name_map,
            cache_context,
            cache_request_stats,
            capture,
        )
        .await
    } else {
        // 非流式响应：仅在配置开启时提取 thinking 块
        let extract_thinking = state.extract_thinking && thinking_enabled;
        handle_non_stream_request(
            provider,
            &request_body,
            &payload.model,
            "/v1/messages",
            input_tokens,
            extract_thinking,
            tool_name_map,
            cache_context,
            cache_request_stats,
            capture,
        )
        .await
    }
}

/// 处理流式请求
#[allow(clippy::too_many_arguments)]
async fn handle_stream_request(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    request_body: &str,
    model: &str,
    input_tokens: i32,
    thinking_enabled: bool,
    tool_name_map: std::collections::HashMap<String, String>,
    cache_context: Option<CacheContext>,
    cache_request_stats: PromptCacheRequestStats,
    mut capture: CaptureSession,
) -> Response {
    // 调用 Kiro API（支持多凭据故障转移）
    let result = match provider.call_api_stream(request_body).await {
        Ok(resp) => resp,
        Err(e) => {
            capture.finish("provider_error", Some(e.to_string())).await;
            return map_provider_error(e);
        }
    };
    capture.set_credential_id(result.credential_id);
    if capture.is_enabled() {
        tracing::info!(
            capture_id = %capture.capture_id(),
            credential_id = result.credential_id,
            "Kiro 诊断捕获已启用"
        );
    }

    // 创建流处理上下文
    let mut ctx =
        StreamContext::new_with_thinking(model, input_tokens, thinking_enabled, tool_name_map);
    ctx.set_metering_recorder(provider.metering_recorder(result.credential_id));

    // 依据实际使用的凭据计算模拟缓存使用量，并登记本次请求的指纹。
    //
    // Tradeoff（有意区别于 Kiro-Go 的流结束后登记）：在上游返回 2xx 后、
    // 响应流开始前立即登记，同会话紧随的并发请求能立刻命中指纹；代价是
    // 若之后流中断或 200 内含错误事件，本次前缀仍被视为已缓存，下次请求
    // 会被模拟成 cache hit（计费偏少）。这是账面模拟而非真实缓存，上游
    // 已接受请求时前缀大概率已进入其缓存，偏差方向对用户有利，可接受。
    // 若要保守计费（宁多算不少算），应把 update 延迟到流成功结束后。
    if let Some(cc) = &cache_context {
        let usage = cc.tracker.compute(result.credential_id, &cc.profile);
        let observation = cc.usage_observation(&usage);
        cc.tracker.update(result.credential_id, &cc.profile);
        ctx.cache_usage = Some(usage);
        ctx.cache_usage_observation = Some(observation);
    }
    log_cache_profile_observation(
        "/v1/messages",
        model,
        true,
        result.credential_id,
        input_tokens,
        None,
        cache_request_stats,
        cache_context.as_ref(),
        ctx.cache_usage.as_ref(),
    );

    // 生成初始事件
    let initial_events = ctx.generate_initial_events();

    // 创建 SSE 流
    let stream = create_sse_stream(result.into_body_stream(), ctx, initial_events, capture);

    // 返回 SSE 响应
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "keep-alive")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// Ping 事件间隔（25秒）
const PING_INTERVAL_SECS: u64 = 25;

/// 创建 ping 事件的 SSE 字符串
fn create_ping_sse() -> Bytes {
    Bytes::from("event: ping\ndata: {\"type\": \"ping\"}\n\n")
}

/// 创建 SSE 事件流
fn create_sse_stream(
    body_stream: impl Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
    ctx: StreamContext,
    initial_events: Vec<SseEvent>,
    capture: CaptureSession,
) -> impl Stream<Item = Result<Bytes, Infallible>> {
    // 先发送初始事件
    let initial_stream = stream::iter(
        initial_events
            .into_iter()
            .map(|e| Ok(Bytes::from(e.to_sse_string()))),
    );

    // 然后处理 Kiro 响应流，同时每25秒发送 ping 保活

    let processing_stream = stream::unfold(
        (body_stream, ctx, EventStreamDecoder::new(), false, interval(Duration::from_secs(PING_INTERVAL_SECS)), Some(capture)),
        |(mut body_stream, mut ctx, mut decoder, finished, mut ping_interval, mut capture)| async move {
            if finished {
                return None;
            }

            // 使用 select! 同时等待数据和 ping 定时器
            tokio::select! {
                // 处理数据流
                chunk_result = body_stream.next() => {
                    match chunk_result {
                        Some(Ok(chunk)) => {
                            // 解码事件
                            if let Err(e) = decoder.feed(&chunk) {
                                tracing::warn!("缓冲区溢出: {}", e);
                            }

                            let mut events = Vec::new();
                            for result in decoder.decode_iter() {
                                match result {
                                    Ok(frame) => {
                                        if let Some(capture) = capture.as_mut() {
                                            capture.record_frame(&frame);
                                        }
                                        if let Ok(event) = Event::from_frame(frame) {
                                            let sse_events = ctx.process_kiro_event(&event);
                                            events.extend(sse_events);
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!("解码事件失败: {}", e);
                                    }
                                }
                            }

                            // 转换为 SSE 字节流
                            let bytes: Vec<Result<Bytes, Infallible>> = events
                                .into_iter()
                                .map(|e| Ok(Bytes::from(e.to_sse_string())))
                                .collect();

                            Some((stream::iter(bytes), (body_stream, ctx, decoder, false, ping_interval, capture)))
                        }
                        Some(Err(e)) => {
                            tracing::error!("读取响应流失败: {}", e);
                            if let Some(capture) = capture.take() {
                                capture.finish("body_error", Some(e.to_string())).await;
                            }
                            // 发送最终事件并结束
                            let final_events = ctx.generate_final_events();
                            let bytes: Vec<Result<Bytes, Infallible>> = final_events
                                .into_iter()
                                .map(|e| Ok(Bytes::from(e.to_sse_string())))
                                .collect();
                            Some((stream::iter(bytes), (body_stream, ctx, decoder, true, ping_interval, capture)))
                        }
                        None => {
                            if let Some(capture) = capture.take() {
                                capture.finish("complete", None).await;
                            }
                            // 流结束，发送最终事件
                            let final_events = ctx.generate_final_events();
                            let bytes: Vec<Result<Bytes, Infallible>> = final_events
                                .into_iter()
                                .map(|e| Ok(Bytes::from(e.to_sse_string())))
                                .collect();
                            Some((stream::iter(bytes), (body_stream, ctx, decoder, true, ping_interval, capture)))
                        }
                    }
                }
                // 发送 ping 保活
                _ = ping_interval.tick() => {
                    tracing::trace!("发送 ping 保活事件");
                    let bytes: Vec<Result<Bytes, Infallible>> = vec![Ok(create_ping_sse())];
                    Some((stream::iter(bytes), (body_stream, ctx, decoder, false, ping_interval, capture)))
                }
            }
        },
    )
    .flatten();

    initial_stream.chain(processing_stream)
}

#[allow(clippy::too_many_arguments)]
fn log_cache_profile_observation(
    endpoint: &'static str,
    model: &str,
    stream: bool,
    credential_id: u64,
    request_estimated_input: i32,
    final_context_input: Option<i32>,
    request_stats: PromptCacheRequestStats,
    cache_context: Option<&CacheContext>,
    cache_usage: Option<&PromptCacheUsage>,
) {
    let breakpoint_count = cache_context
        .map(|cc| cc.profile.breakpoint_count())
        .unwrap_or(0);
    let eligible_breakpoint_count = cache_context
        .map(|cc| cc.profile.eligible_breakpoint_count())
        .unwrap_or(0);
    let cache_creation_input_tokens = cache_usage
        .map(|usage| usage.cache_creation_input_tokens)
        .unwrap_or(0);
    let cache_read_input_tokens = cache_usage
        .map(|usage| usage.cache_read_input_tokens)
        .unwrap_or(0);

    tracing::info!(
        endpoint = endpoint,
        model = %model,
        stream = stream,
        credential_id = credential_id,
        request_estimated_input = request_estimated_input.max(0),
        final_context_input = ?final_context_input.map(|v| v.max(0)),
        has_image = request_stats.image_count > 0,
        image_count = request_stats.image_count,
        cache_control_present = request_stats.cache_control_count > 0,
        cache_control_count = request_stats.cache_control_count,
        profile_built = cache_context.is_some(),
        breakpoint_count = breakpoint_count,
        eligible_breakpoint_count = eligible_breakpoint_count,
        cache_creation_input_tokens = cache_creation_input_tokens,
        cache_read_input_tokens = cache_read_input_tokens,
        "kiro cache profile observation"
    );
}

use super::converter::get_context_window_size;
use super::stream::REFUSAL_STOP_REASON;

/// `/v1/messages` 非流式路径累积的一轮上游事件。
struct NonStreamTurn {
    text_content: String,
    reasoning_text: String,
    reasoning_signature: Option<String>,
    tool_uses: Vec<serde_json::Value>,
    has_tool_use: bool,
    stop_reason: String,
    stop_details: Option<serde_json::Value>,
    refused: bool,
    context_input_tokens: Option<i32>,
    tool_json_buffers: std::collections::HashMap<String, String>,
}

impl NonStreamTurn {
    fn new() -> Self {
        Self {
            text_content: String::new(),
            reasoning_text: String::new(),
            reasoning_signature: None,
            tool_uses: Vec::new(),
            has_tool_use: false,
            stop_reason: "end_turn".to_string(),
            stop_details: None,
            refused: false,
            context_input_tokens: None,
            tool_json_buffers: std::collections::HashMap::new(),
        }
    }

    fn apply(
        &mut self,
        event: Event,
        model: &str,
        tool_name_map: &std::collections::HashMap<String, String>,
        metering_recorder: Option<&crate::kiro::provider::MeteringRecorder>,
    ) {
        match event {
            Event::AssistantResponse(resp) => {
                self.text_content.push_str(&resp.content);
            }
            Event::ReasoningContent(reasoning) => {
                self.reasoning_text.push_str(&reasoning.text);
                if let Some(sig) = reasoning.signature {
                    self.reasoning_signature = Some(sig);
                }
            }
            Event::ToolUse(tool_use) => {
                self.has_tool_use = true;

                self.tool_json_buffers
                    .entry(tool_use.tool_use_id.clone())
                    .or_default()
                    .push_str(&tool_use.input);

                if tool_use.stop {
                    let input = {
                        let buffer = self
                            .tool_json_buffers
                            .get(&tool_use.tool_use_id)
                            .map(String::as_str)
                            .unwrap_or("");
                        if buffer.is_empty() {
                            serde_json::json!({})
                        } else {
                            serde_json::from_str(buffer).unwrap_or_else(|e| {
                                tracing::warn!(
                                    "工具输入 JSON 解析失败: {}, tool_use_id: {}",
                                    e,
                                    tool_use.tool_use_id
                                );
                                serde_json::json!({})
                            })
                        }
                    };

                    let original_name = tool_name_map
                        .get(&tool_use.name)
                        .cloned()
                        .unwrap_or_else(|| tool_use.name.clone());

                    self.tool_uses.push(json!({
                        "type": "tool_use",
                        "id": tool_use.tool_use_id,
                        "name": original_name,
                        "input": input
                    }));
                }
            }
            Event::ContextUsage(context_usage) => {
                let window_size = get_context_window_size(model);
                let actual_input_tokens =
                    (context_usage.context_usage_percentage * (window_size as f64) / 100.0) as i32;
                self.context_input_tokens = Some(actual_input_tokens);
                // 拒答是终态，后到的 100% contextUsage 不得改写成可重试的窗口溢出。
                if context_usage.context_usage_percentage >= 100.0 && !self.refused {
                    self.stop_reason = "model_context_window_exceeded".to_string();
                }
                tracing::debug!(
                    "收到 contextUsageEvent: {}%, 计算 input_tokens: {}",
                    context_usage.context_usage_percentage,
                    actual_input_tokens
                );
            }
            Event::Metering(metering) => {
                if let Some(recorder) = metering_recorder {
                    recorder.observe(metering.usage);
                }
                tracing::debug!(
                    credits = metering.usage,
                    input_tokens = metering.input_tokens,
                    output_tokens = metering.output_tokens,
                    "收到 Kiro meteringEvent"
                );
            }
            Event::Metadata(metadata) => {
                if let Some(refusal) = metadata.content_filter_refusal() {
                    tracing::warn!("上游内容过滤拒答: {}", refusal.summary());
                    self.refused = true;
                    self.stop_reason = REFUSAL_STOP_REASON.to_string();
                    self.stop_details = Some(refusal.to_anthropic_stop_details());
                }
            }
            Event::Exception { exception_type, .. }
                if exception_type == "ContentLengthExceededException" && !self.refused =>
            {
                self.stop_reason = "max_tokens".to_string();
            }
            _ => {}
        }
    }

    /// 非流式 `/v1/messages` 最终写入响应的 stop_reason 与 stop_details。
    /// 拒答优先于同流内的 tool_use / max_tokens / 上下文溢出。
    fn anthropic_stop(&self) -> (String, Option<serde_json::Value>) {
        if self.refused {
            let details = self.stop_details.clone().unwrap_or_else(|| {
                json!({
                    "type": "refusal",
                    "category": null,
                    "explanation": null
                })
            });
            return (REFUSAL_STOP_REASON.to_string(), Some(details));
        }
        if self.has_tool_use && self.stop_reason == "end_turn" {
            return ("tool_use".to_string(), None);
        }
        (self.stop_reason.clone(), None)
    }
}

/// 处理非流式请求
#[allow(clippy::too_many_arguments)]
async fn handle_non_stream_request(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    request_body: &str,
    model: &str,
    endpoint: &'static str,
    input_tokens: i32,
    thinking_enabled: bool,
    tool_name_map: std::collections::HashMap<String, String>,
    cache_context: Option<CacheContext>,
    cache_request_stats: PromptCacheRequestStats,
    mut capture: CaptureSession,
) -> Response {
    // 调用 Kiro API（支持多凭据故障转移）
    let result = match provider.call_api(request_body).await {
        Ok(resp) => resp,
        Err(e) => {
            capture.finish("provider_error", Some(e.to_string())).await;
            return map_provider_error(e);
        }
    };
    capture.set_credential_id(result.credential_id);

    // 依据实际使用的凭据计算模拟缓存使用量并登记指纹。
    // 登记时机与流式路径一致（2xx 即登记，见 handle_stream_request 的 tradeoff 注释）。
    let (cache_usage, cache_observation) = if let Some(cc) = cache_context.as_ref() {
        let usage = cc.tracker.compute(result.credential_id, &cc.profile);
        let observation = cc.usage_observation(&usage);
        cc.tracker.update(result.credential_id, &cc.profile);
        (Some(usage), Some(observation))
    } else {
        (None, None)
    };

    // 读取响应体
    let body_bytes = match result.response.bytes().await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!("读取响应体失败: {}", e);
            capture.finish("body_error", Some(e.to_string())).await;
            return (
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse::new(
                    "api_error",
                    format!("读取响应失败: {}", e),
                )),
            )
                .into_response();
        }
    };

    // 解析事件流
    let mut decoder = EventStreamDecoder::new();
    if let Err(e) = decoder.feed(&body_bytes) {
        tracing::warn!("缓冲区溢出: {}", e);
    }

    let mut turn = NonStreamTurn::new();
    let metering_recorder = provider.metering_recorder(result.credential_id);

    for result in decoder.decode_iter() {
        match result {
            Ok(frame) => {
                capture.record_frame(&frame);
                if let Ok(event) = Event::from_frame(frame) {
                    turn.apply(event, model, &tool_name_map, Some(&metering_recorder));
                }
            }
            Err(e) => {
                tracing::warn!("解码事件失败: {}", e);
            }
        }
    }

    metering_recorder.commit();

    let (stop_reason, stop_details) = turn.anthropic_stop();
    let text_content = turn.text_content;
    let reasoning_text = turn.reasoning_text;
    let reasoning_signature = turn.reasoning_signature;
    let tool_uses = turn.tool_uses;
    let context_input_tokens = turn.context_input_tokens;

    // 构建响应内容
    let mut content: Vec<serde_json::Value> = Vec::new();

    if thinking_enabled {
        // 从完整文本中提取内嵌 `<thinking>` XML 块（Q 上游非流式常把推理嵌在 assistant 文本里）
        let (xml_thinking, remaining_text) =
            super::stream::extract_thinking_from_complete_text(&text_content);

        // 优先用独立 reasoningContentEvent 聚合的推理内容；没有再回退到 XML 提取。
        // （新模型走 reasoningContentEvent，旧路径走内嵌 <thinking>，两者互斥。）
        let final_thinking = if !reasoning_text.is_empty() {
            Some(reasoning_text.clone())
        } else {
            xml_thinking
        };

        // thinking 块必须排在 text 之前（Anthropic 协议要求）。
        // signature 字段必须存在：有上游 signature 用真实值（下一轮写回 history 才合法），
        // 否则空串占位（客户端 SDK 接受）。
        if let Some(thinking_text) = final_thinking {
            content.push(json!({
                "type": "thinking",
                "thinking": thinking_text,
                "signature": reasoning_signature.clone().unwrap_or_default()
            }));
        }

        if !remaining_text.is_empty() {
            content.push(json!({
                "type": "text",
                "text": remaining_text
            }));
        }
    } else if !text_content.is_empty() {
        content.push(json!({
            "type": "text",
            "text": text_content
        }));
    }

    content.extend(tool_uses);

    // 估算输出 tokens
    let output_tokens = token::estimate_output_tokens(&content);

    // 使用从 contextUsageEvent 计算的 input_tokens，如果没有则使用估算值
    let final_input_tokens = context_input_tokens.unwrap_or(input_tokens);
    log_cache_profile_observation(
        endpoint,
        model,
        false,
        result.credential_id,
        input_tokens,
        context_input_tokens,
        cache_request_stats,
        cache_context.as_ref(),
        cache_usage.as_ref(),
    );

    // 构建 Anthropic 响应
    let mut response_body = json!({
        "id": format!("msg_{}", Uuid::new_v4().to_string().replace('-', "")),
        "type": "message",
        "role": "assistant",
        "content": content,
        "model": model,
        "stop_reason": stop_reason,
        "stop_sequence": null,
        "usage": build_usage_json_with_observation(
            final_input_tokens,
            output_tokens,
            cache_usage.as_ref(),
            context_input_tokens,
            cache_observation.as_ref(),
        )
    });
    if let Some(details) = stop_details {
        response_body["stop_details"] = details;
    }

    capture.finish("complete", None).await;

    (StatusCode::OK, Json(response_body)).into_response()
}

/// 检测模型名是否包含 "thinking" 后缀，若包含则覆写 thinking 配置
///
/// - Opus 4.6：覆写为 adaptive 类型
/// - 其他模型：覆写为 enabled 类型
/// - budget_tokens 固定为 20000
fn override_thinking_from_model_name(payload: &mut MessagesRequest) {
    let model_lower = payload.model.to_lowercase();
    if !model_lower.contains("thinking") {
        return;
    }

    let is_adaptive_thinking = (model_lower.contains("opus")
        && (model_lower.contains("4-6") || model_lower.contains("4.6")))
        || model_lower.contains("sonnet-5")
        || model_lower.contains("opus-5")
        || model_lower.contains("fable");

    let thinking_type = if is_adaptive_thinking {
        "adaptive"
    } else {
        "enabled"
    };

    tracing::info!(
        model = %payload.model,
        thinking_type = thinking_type,
        "模型名包含 thinking 后缀，覆写 thinking 配置"
    );

    payload.thinking = Some(Thinking {
        thinking_type: thinking_type.to_string(),
        budget_tokens: 20000,
    });

    if is_adaptive_thinking {
        if super::converter::map_model(&payload.model).as_deref() == Some("claude-opus-5.5") {
            // The live Kiro catalog defaults Opus 5.5 to medium; retain explicit effort.
            payload.output_config.get_or_insert(OutputConfig {
                effort: "medium".to_string(),
            });
        } else {
            payload.output_config = Some(OutputConfig {
                effort: "high".to_string(),
            });
        }
    }
}

/// POST /v1/messages/count_tokens
///
/// 计算消息的 token 数量
pub async fn count_tokens(
    JsonExtractor(payload): JsonExtractor<CountTokensRequest>,
) -> impl IntoResponse {
    tracing::info!(
        model = %payload.model,
        message_count = %payload.messages.len(),
        "Received POST /v1/messages/count_tokens request"
    );

    let total_tokens = token::count_all_tokens(
        payload.model,
        payload.system,
        payload.messages,
        payload.tools,
    ) as i32;

    Json(CountTokensResponse {
        input_tokens: total_tokens.max(1),
    })
}

/// POST /cc/v1/messages
///
/// Claude Code 兼容端点，与 /v1/messages 的区别在于：
/// - 流式响应会等待 kiro 端返回 contextUsageEvent 后再发送 message_start
/// - message_start 中的 input_tokens 是从 contextUsageEvent 计算的准确值
pub async fn post_messages_cc(
    State(state): State<AppState>,
    JsonExtractor(mut payload): JsonExtractor<MessagesRequest>,
) -> Response {
    tracing::info!(
        model = %payload.model,
        max_tokens = %payload.max_tokens,
        stream = %payload.stream,
        message_count = %payload.messages.len(),
        "Received POST /cc/v1/messages request"
    );

    // 检查 KiroProvider 是否可用
    let provider = match &state.kiro_provider {
        Some(p) => p.clone(),
        None => {
            tracing::error!("KiroProvider 未配置");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse::new(
                    "service_unavailable",
                    "Kiro API provider not configured",
                )),
            )
                .into_response();
        }
    };

    // 检测模型名是否包含 "thinking" 后缀，若包含则覆写 thinking 配置
    override_thinking_from_model_name(&mut payload);

    // 检查是否为 WebSearch 请求
    if websearch::has_web_search_tool(&payload) {
        tracing::info!("检测到 WebSearch 工具，路由到 WebSearch 处理");

        // 估算输入 tokens
        let input_tokens = token::count_all_tokens(
            payload.model.clone(),
            payload.system.clone(),
            payload.messages.clone(),
            payload.tools.clone(),
        ) as i32;

        return websearch::handle_websearch_request(provider, &payload, input_tokens).await;
    }

    // 转换请求
    let conversion_result = match convert_request(&payload) {
        Ok(result) => result,
        Err(e) => {
            let (error_type, message) = match &e {
                ConversionError::UnsupportedModel(model) => {
                    ("invalid_request_error", format!("模型不支持: {}", model))
                }
                ConversionError::EmptyMessages => {
                    ("invalid_request_error", "消息列表为空".to_string())
                }
            };
            tracing::warn!("请求转换失败: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse::new(error_type, message)),
            )
                .into_response();
        }
    };

    // 构建 Kiro 请求（profile_arn 由 provider 层根据实际凭据注入）
    let kiro_request = KiroRequest {
        conversation_state: conversion_result.conversation_state,
        profile_arn: None,
        additional_model_request_fields: conversion_result.additional_model_request_fields,
    };

    let request_body = match serde_json::to_string(&kiro_request) {
        Ok(body) => body,
        Err(e) => {
            tracing::error!("序列化请求失败: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse::new(
                    "internal_error",
                    format!("序列化请求失败: {}", e),
                )),
            )
                .into_response();
        }
    };

    tracing::debug!("Kiro request body: {}", request_body);

    // 估算输入 tokens
    let input_tokens = token::count_all_tokens(
        payload.model.clone(),
        payload.system.clone(),
        payload.messages.clone(),
        payload.tools.clone(),
    ) as i32;
    let cache_request_stats = inspect_claude_cache_markers(&payload);

    // 构建缓存画像（请求无 cache_control 断点时为 None，usage 不附加 cache 字段）
    let cache_context = state
        .cache_tracker
        .build_claude_profile(&payload)
        .map(|mut profile| {
            profile.raise_total_input_tokens(input_tokens);
            CacheContext {
                tracker: state.cache_tracker.clone(),
                profile: std::sync::Arc::new(profile),
            }
        });

    // 检查是否启用了thinking
    let thinking_enabled = payload
        .thinking
        .as_ref()
        .map(|t| t.is_enabled())
        .unwrap_or(false);

    let tool_name_map = conversion_result.tool_name_map;
    let capture = CaptureSession::new(&request_body, &payload.model, payload.stream);

    if payload.stream {
        // 流式响应（缓冲模式）
        handle_stream_request_buffered(
            provider,
            &request_body,
            &payload.model,
            input_tokens,
            thinking_enabled,
            tool_name_map,
            cache_context,
            cache_request_stats,
            capture,
        )
        .await
    } else {
        // 非流式响应：仅在配置开启时提取 thinking 块
        let extract_thinking = state.extract_thinking && thinking_enabled;
        handle_non_stream_request(
            provider,
            &request_body,
            &payload.model,
            "/cc/v1/messages",
            input_tokens,
            extract_thinking,
            tool_name_map,
            cache_context,
            cache_request_stats,
            capture,
        )
        .await
    }
}

/// 处理流式请求（缓冲版本）
///
/// 与 `handle_stream_request` 不同，此函数会缓冲所有事件直到流结束，
/// 然后用从 contextUsageEvent 计算的正确 input_tokens 生成 message_start 事件。
#[allow(clippy::too_many_arguments)]
async fn handle_stream_request_buffered(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    request_body: &str,
    model: &str,
    estimated_input_tokens: i32,
    thinking_enabled: bool,
    tool_name_map: std::collections::HashMap<String, String>,
    cache_context: Option<CacheContext>,
    cache_request_stats: PromptCacheRequestStats,
    mut capture: CaptureSession,
) -> Response {
    // 调用 Kiro API（支持多凭据故障转移）
    let result = match provider.call_api_stream(request_body).await {
        Ok(resp) => resp,
        Err(e) => {
            capture.finish("provider_error", Some(e.to_string())).await;
            return map_provider_error(e);
        }
    };
    capture.set_credential_id(result.credential_id);
    if capture.is_enabled() {
        tracing::info!(
            capture_id = %capture.capture_id(),
            credential_id = result.credential_id,
            "Kiro 诊断捕获已启用"
        );
    }

    // 创建缓冲流处理上下文
    let mut ctx = BufferedStreamContext::new(
        model,
        estimated_input_tokens,
        thinking_enabled,
        tool_name_map,
    );
    ctx.set_metering_recorder(provider.metering_recorder(result.credential_id));

    // 依据实际使用的凭据计算模拟缓存使用量并登记指纹。
    // 登记时机与 handle_stream_request 一致（2xx 即登记，tradeoff 见彼处注释）。
    let mut cache_usage_for_log = None;
    if let Some(cc) = &cache_context {
        let usage = cc.tracker.compute(result.credential_id, &cc.profile);
        let observation = cc.usage_observation(&usage);
        cc.tracker.update(result.credential_id, &cc.profile);
        ctx.set_cache_usage_with_observation(usage, observation);
        cache_usage_for_log = Some(usage);
    }
    log_cache_profile_observation(
        "/cc/v1/messages",
        model,
        true,
        result.credential_id,
        estimated_input_tokens,
        None,
        cache_request_stats,
        cache_context.as_ref(),
        cache_usage_for_log.as_ref(),
    );

    // 创建缓冲 SSE 流
    let stream = create_buffered_sse_stream(result.into_body_stream(), ctx, capture);

    // 返回 SSE 响应
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "keep-alive")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// 创建缓冲 SSE 事件流
///
/// 工作流程：
/// 1. 等待上游流完成，期间只发送 ping 保活信号
/// 2. 使用 StreamContext 的事件处理逻辑处理所有 Kiro 事件，结果缓存
/// 3. 流结束后，用正确的 input_tokens 更正 message_start 事件
/// 4. 一次性发送所有事件
fn create_buffered_sse_stream(
    body_stream: impl Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
    ctx: BufferedStreamContext,
    capture: CaptureSession,
) -> impl Stream<Item = Result<Bytes, Infallible>> {
    stream::unfold(
        (
            body_stream,
            ctx,
            EventStreamDecoder::new(),
            false,
            interval(Duration::from_secs(PING_INTERVAL_SECS)),
            Some(capture),
        ),
        |(mut body_stream, mut ctx, mut decoder, finished, mut ping_interval, mut capture)| async move {
            if finished {
                return None;
            }

            loop {
                tokio::select! {
                    // 使用 biased 模式，优先检查 ping 定时器
                    // 避免在上游 chunk 密集时 ping 被"饿死"
                    biased;

                    // 优先检查 ping 保活（等待期间唯一发送的数据）
                    _ = ping_interval.tick() => {
                        tracing::trace!("发送 ping 保活事件（缓冲模式）");
                        let bytes: Vec<Result<Bytes, Infallible>> = vec![Ok(create_ping_sse())];
                        return Some((stream::iter(bytes), (body_stream, ctx, decoder, false, ping_interval, capture)));
                    }

                    // 然后处理数据流
                    chunk_result = body_stream.next() => {
                        match chunk_result {
                            Some(Ok(chunk)) => {
                                // 解码事件
                                if let Err(e) = decoder.feed(&chunk) {
                                    tracing::warn!("缓冲区溢出: {}", e);
                                }

                                for result in decoder.decode_iter() {
                                    match result {
                                        Ok(frame) => {
                                            if let Some(capture) = capture.as_mut() {
                                                capture.record_frame(&frame);
                                            }
                                            if let Ok(event) = Event::from_frame(frame) {
                                                // 缓冲事件（复用 StreamContext 的处理逻辑）
                                                ctx.process_and_buffer(&event);
                                            }
                                        }
                                        Err(e) => {
                                            tracing::warn!("解码事件失败: {}", e);
                                        }
                                    }
                                }
                                // 继续读取下一个 chunk，不发送任何数据
                            }
                            Some(Err(e)) => {
                                tracing::error!("读取响应流失败: {}", e);
                                if let Some(capture) = capture.take() {
                                    capture.finish("body_error", Some(e.to_string())).await;
                                }
                                // 发生错误，完成处理并返回所有事件
                                let all_events = ctx.finish_and_get_all_events();
                                let bytes: Vec<Result<Bytes, Infallible>> = all_events
                                    .into_iter()
                                    .map(|e| Ok(Bytes::from(e.to_sse_string())))
                                    .collect();
                                return Some((stream::iter(bytes), (body_stream, ctx, decoder, true, ping_interval, capture)));
                            }
                            None => {
                                if let Some(capture) = capture.take() {
                                    capture.finish("complete", None).await;
                                }
                                // 流结束，完成处理并返回所有事件（已更正 input_tokens）
                                let all_events = ctx.finish_and_get_all_events();
                                let bytes: Vec<Result<Bytes, Infallible>> = all_events
                                    .into_iter()
                                    .map(|e| Ok(Bytes::from(e.to_sse_string())))
                                    .collect();
                                return Some((stream::iter(bytes), (body_stream, ctx, decoder, true, ping_interval, capture)));
                            }
                        }
                    }
                }
            }
        },
    )
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages_request(model: &str) -> MessagesRequest {
        serde_json::from_value(serde_json::json!({
            "model": model,
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .unwrap()
    }

    #[test]
    fn map_all_credentials_cooling_error_to_429_with_retry_after() {
        let response = map_provider_error(
            AllCredentialsCoolingDownError {
                retry_after_secs: 9,
            }
            .into(),
        );

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "9");
    }

    #[test]
    fn opus_5_thinking_uses_adaptive_high_effort() {
        let mut payload = messages_request("claude-opus-5-thinking");

        override_thinking_from_model_name(&mut payload);

        let thinking = payload.thinking.unwrap();
        assert_eq!(thinking.thinking_type, "adaptive");
        assert_eq!(thinking.budget_tokens, 20_000);
        assert_eq!(payload.output_config.unwrap().effort, "high");
    }

    #[test]
    fn opus_55_thinking_uses_adaptive() {
        for model in ["claude-opus-5-5-thinking", "claude-opus-5.5-thinking"] {
            let mut payload = messages_request(model);
            override_thinking_from_model_name(&mut payload);
            assert_eq!(payload.thinking.as_ref().unwrap().thinking_type, "adaptive");
            assert_eq!(payload.output_config.as_ref().unwrap().effort, "medium");
            payload.output_config = Some(OutputConfig {
                effort: "xhigh".to_string(),
            });
            override_thinking_from_model_name(&mut payload);
            assert_eq!(payload.output_config.unwrap().effort, "xhigh");
        }
    }

    #[tokio::test]
    async fn models_list_includes_opus_5_variants() {
        let response = get_models().await.into_response();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let ids: Vec<&str> = value["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|model| model["id"].as_str())
            .collect();

        assert!(ids.contains(&"claude-fable-5-1"));
        assert!(ids.contains(&"claude-fable-5-1-thinking"));
        assert!(ids.contains(&"claude-opus-5-5"));
        assert!(ids.contains(&"claude-opus-5-5-thinking"));
        assert!(ids.contains(&"claude-opus-5"));
        assert!(ids.contains(&"claude-opus-5-thinking"));
    }

    /// `/v1/messages` 非流式：metadataEvent CONTENT_FILTERED、没有 assistant 文本。
    /// 随后的 contextUsage 100% 不得把拒答改成 end_turn 或 model_context_window_exceeded。
    #[test]
    fn non_stream_messages_content_filtered_metadata_is_refusal_not_end_turn() {
        use crate::kiro::parser::decoder::EventStreamDecoder;
        use crate::kiro::parser::frame::encode_event_frame;

        let explanation = "Your access to this model has been temporarily restricted due to excessive content refusals.";
        let metadata = serde_json::json!({
            "stopDetails": { "refusal": { "explanation": explanation } },
            "stopReason": "CONTENT_FILTERED"
        });
        let context = serde_json::json!({ "contextUsagePercentage": 100.0 });
        let mut bytes = encode_event_frame("metadataEvent", metadata.to_string().as_bytes());
        bytes.extend(encode_event_frame(
            "contextUsageEvent",
            context.to_string().as_bytes(),
        ));

        let mut decoder = EventStreamDecoder::new();
        decoder.feed(&bytes).unwrap();
        let mut turn = NonStreamTurn::new();
        let mut saw_assistant_text = false;
        for frame in decoder.decode_iter() {
            let event = Event::from_frame(frame.expect("frame")).expect("event");
            if let Event::AssistantResponse(resp) = &event
                && !resp.content.is_empty()
            {
                saw_assistant_text = true;
            }
            turn.apply(
                event,
                "claude-opus-5-5",
                &std::collections::HashMap::new(),
                None,
            );
        }
        turn.apply(
            Event::Exception {
                exception_type: "ContentLengthExceededException".to_string(),
                message: "too long".to_string(),
            },
            "claude-opus-5-5",
            &std::collections::HashMap::new(),
            None,
        );

        assert!(!saw_assistant_text);
        assert!(turn.text_content.is_empty());
        let (stop_reason, stop_details) = turn.anthropic_stop();
        let mut body = json!({
            "role": "assistant",
            "content": [],
            "stop_reason": stop_reason,
            "stop_sequence": null
        });
        if let Some(details) = stop_details {
            body["stop_details"] = details;
        }
        assert_eq!(body["stop_reason"], "refusal");
        assert_ne!(body["stop_reason"], "end_turn");
        assert_ne!(body["stop_reason"], "model_context_window_exceeded");
        assert_ne!(body["stop_reason"], "max_tokens");
        assert_eq!(body["stop_details"]["type"], "refusal");
        assert_eq!(body["stop_details"]["explanation"], explanation);
        assert!(body["stop_details"]["category"].is_null());
        assert!(body["content"].as_array().unwrap().is_empty());
    }
}
