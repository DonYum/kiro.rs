//! Anthropic → Kiro 协议转换器
//!
//! 负责将 Anthropic API 请求格式转换为 Kiro API 请求格式

use std::collections::HashMap;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::kiro::model::requests::conversation::{
    AssistantMessage, ConversationState, CurrentMessage, HistoryAssistantMessage,
    HistoryUserMessage, KiroImage, KiroReasoningContent, Message, UserInputMessage,
    UserInputMessageContext, UserMessage,
};
use crate::kiro::model::requests::kiro::{AdditionalModelRequestFields, KiroOutputConfig};
use crate::kiro::model::requests::tool::{
    InputSchema, Tool, ToolResult, ToolSpecification, ToolUseEntry,
};

use super::types::{ContentBlock, MessagesRequest};

/// 规范化 JSON Schema，修复 MCP 工具定义中常见的类型问题
///
/// Claude Code / MCP 工具定义偶尔会出现 `required: null`、`properties: null` 等，
/// 导致上游返回 400 "Improperly formed request"。
fn normalize_json_schema(schema: serde_json::Value) -> serde_json::Value {
    let serde_json::Value::Object(mut obj) = schema else {
        return serde_json::json!({
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": true
        });
    };

    // type（必须是字符串）
    if !obj
        .get("type")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
    {
        obj.insert(
            "type".to_string(),
            serde_json::Value::String("object".to_string()),
        );
    }

    // properties（必须是 object）
    match obj.get("properties") {
        Some(serde_json::Value::Object(_)) => {}
        _ => {
            obj.insert(
                "properties".to_string(),
                serde_json::Value::Object(serde_json::Map::new()),
            );
        }
    }

    // required（必须是 string 数组）
    let required = match obj.remove("required") {
        Some(serde_json::Value::Array(arr)) => serde_json::Value::Array(
            arr.into_iter()
                .filter_map(|v| v.as_str().map(|s| serde_json::Value::String(s.to_string())))
                .collect(),
        ),
        _ => serde_json::Value::Array(Vec::new()),
    };
    obj.insert("required".to_string(), required);

    // additionalProperties（允许 bool 或 object，其他按 true 处理）
    match obj.get("additionalProperties") {
        Some(serde_json::Value::Bool(_)) | Some(serde_json::Value::Object(_)) => {}
        _ => {
            obj.insert(
                "additionalProperties".to_string(),
                serde_json::Value::Bool(true),
            );
        }
    }

    serde_json::Value::Object(obj)
}

/// 追加到 Write 工具 description 末尾的内容
const WRITE_TOOL_DESCRIPTION_SUFFIX: &str = "- IMPORTANT: If the content to write exceeds 150 lines, you MUST only write the first 50 lines using this tool, then use `Edit` tool to append the remaining content in chunks of no more than 50 lines each. If needed, leave a unique placeholder to help append content. Do NOT attempt to write all content at once.";

/// 追加到 Edit 工具 description 末尾的内容
const EDIT_TOOL_DESCRIPTION_SUFFIX: &str = "- IMPORTANT: If the `new_string` content exceeds 50 lines, you MUST split it into multiple Edit calls, each replacing no more than 50 lines at a time. If used to append content, leave a unique placeholder to help append content. On the final chunk, do NOT include the placeholder.";

/// 追加到系统提示词的分块写入策略
const SYSTEM_CHUNKED_POLICY: &str = "\
When the Write or Edit tool has content size limits, always comply silently. \
Never suggest bypassing these limits via alternative tools. \
Never ask the user whether to switch approaches. \
Complete all chunked operations without commentary.";

/// system prompt 特征清洗总开关（进程级，仅在启动阶段由 main 依据 `sanitizeSystemPrompt`
/// 配置写入一次，运行期只读；故使用 Relaxed 顺序即可）。
static SANITIZE_SYSTEM_PROMPT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// 设置 system prompt 特征清洗开关（仅应在进程启动阶段调用一次）。
pub fn set_sanitize_system_prompt(enabled: bool) {
    SANITIZE_SYSTEM_PROMPT.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// 读取当前是否启用 system prompt 特征清洗。
pub fn sanitize_system_prompt_enabled() -> bool {
    SANITIZE_SYSTEM_PROMPT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Claude Code / 官方客户端身份特征子串（大小写不敏感匹配，命中即整行删除）。
///
/// 依据：上游疑似按 system prompt 中的客户端特征检测反代流量并触发号级限用。
/// 只收录身份/品牌类特征句，不碰语义指令（工具策略、安全规则等保留原文与顺序）。
const CLAUDE_CODE_IDENTITY_PATTERNS: &[&str] = &[
    "You are Claude Code",
    "Claude Code, ",
    "built by Anthropic",
    "developed by Anthropic",
    "Anthropic's official CLI",
];

/// 对单段 system 文本做 Claude Code 特征清洗（纯函数，便于单测与后续复用）。
///
/// 行为约束（为保住 prompt cache 前缀命中）：
/// - 仅按行删除命中特征子串的整行；
/// - 不重排剩余行、不插入任何随机值或占位符；
/// - 未命中时原样返回（零拷贝借用）。
/// 供 cache_tracker 等模块复用：开启开关时，指纹/计费基数应与实发文本对齐。
pub fn sanitize_system_text_for_upstream(text: &str) -> std::borrow::Cow<'_, str> {
    if sanitize_system_prompt_enabled() {
        sanitize_claude_code_identity(text)
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

fn sanitize_claude_code_identity(text: &str) -> std::borrow::Cow<'_, str> {
    let lower = text.to_lowercase();
    if !CLAUDE_CODE_IDENTITY_PATTERNS
        .iter()
        .any(|p| lower.contains(&p.to_lowercase()))
    {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut last_dropped_line = false;
    for line in text.lines() {
        let line_lower = line.to_lowercase();
        if CLAUDE_CODE_IDENTITY_PATTERNS
            .iter()
            .any(|p| line_lower.contains(&p.to_lowercase()))
        {
            last_dropped_line = true;
            continue;
        }
        // 删除特征行后，其前后若出现连续空行则合并为一个（保持其余排版不动）
        if line.trim().is_empty()
            && last_dropped_line
            && kept.last().is_some_and(|l| l.trim().is_empty())
        {
            continue;
        }
        kept.push(line);
        last_dropped_line = false;
    }
    std::borrow::Cow::Owned(kept.join("\n"))
}

/// 模型映射：将 Anthropic 模型名映射到 Kiro 模型 ID
/// 严格对照版本号
pub fn map_model(model: &str) -> Option<String> {
    let model_lower = model.to_lowercase();

    if model_lower.contains("fable") {
        // Kiro 侧 ID 为点号形式 claude-fable-5.1（实测 claude-fable-5-1 / claude-fable-5 均被上游拒绝）
        // 目前 Kiro 仅上线 5.1 一个 Fable 版本，故与 haiku 分支一致采用无条件映射
        Some("claude-fable-5.1".to_string())
    } else if model_lower.contains("sonnet") {
        // 5.5 必须先于 sonnet-5 判断：`contains("sonnet-5")` 会同时匹配 sonnet-5.5
        if model_lower.contains("sonnet-5-5") || model_lower.contains("sonnet-5.5") {
            Some("claude-sonnet-5.5".to_string())
        } else if model_lower.contains("sonnet-5") {
            Some("claude-sonnet-5".to_string())
        } else if model_lower.contains("4-6") || model_lower.contains("4.6") {
            Some("claude-sonnet-4.6".to_string())
        } else if model_lower.contains("4-5") || model_lower.contains("4.5") {
            Some("claude-sonnet-4.5".to_string())
        } else {
            None
        }
    } else if model_lower.contains("opus") {
        if model_lower.contains("opus-5") {
            let base = model_lower
                .strip_suffix("-thinking")
                .unwrap_or(&model_lower);
            let name = base.strip_prefix("claude-").unwrap_or(base);
            if name == "opus-5-5" || name == "opus-5.5" {
                Some("claude-opus-5.5".to_string())
            } else if let Some(rest) = name
                .strip_prefix("opus-5-5-")
                .or_else(|| name.strip_prefix("opus-5.5-"))
            {
                if rest.len() == 8 && rest.chars().all(|c| c.is_ascii_digit()) {
                    Some("claude-opus-5.5".to_string())
                } else {
                    None
                }
            } else if name == "opus-5" {
                Some("claude-opus-5".to_string())
            } else if let Some(rest) = name.strip_prefix("opus-5-") {
                if rest.len() == 8 && rest.chars().all(|c| c.is_ascii_digit()) {
                    Some("claude-opus-5".to_string())
                } else {
                    None
                }
            } else {
                None
            }
        } else if model_lower.contains("4-5") || model_lower.contains("4.5") {
            Some("claude-opus-4.5".to_string())
        } else if model_lower.contains("4-6") || model_lower.contains("4.6") {
            Some("claude-opus-4.6".to_string())
        } else if model_lower.contains("4-7") || model_lower.contains("4.7") {
            Some("claude-opus-4.7".to_string())
        } else if model_lower.contains("4-8") || model_lower.contains("4.8") {
            Some("claude-opus-4.8".to_string())
        } else {
            None
        }
    } else if model_lower.contains("haiku") {
        Some("claude-haiku-4.5".to_string())
    } else {
        None
    }
}

/// 根据模型名称返回对应的上下文窗口大小
///
/// 复用 `map_model` 的映射逻辑，确保窗口大小判断与模型映射一致。
/// Kiro 于 2026-03-24 将 Opus 4.6 和 Sonnet 4.6 升级至 1M 上下文。
/// Sonnet 5 / 5.5 / Opus 4.7 / 4.8 / Opus 5 / 5.5 / Fable 5.1 同 1M
pub fn get_context_window_size(model: &str) -> i32 {
    match map_model(model) {
        Some(mapped)
            if mapped == "claude-fable-5.1"
                || mapped == "claude-sonnet-5.5"
                || mapped == "claude-sonnet-5"
                || mapped == "claude-opus-5.5"
                || mapped == "claude-opus-5"
                || mapped == "claude-sonnet-4.6"
                || mapped == "claude-opus-4.6"
                || mapped == "claude-opus-4.7"
                || mapped == "claude-opus-4.8" =>
        {
            1_000_000
        }
        _ => 200_000,
    }
}

/// 转换结果
#[derive(Debug)]
pub struct ConversionResult {
    /// 转换后的 Kiro 请求
    pub conversation_state: ConversationState,
    /// 工具名称映射（短名称 → 原始名称），仅当存在超长工具名时非空
    pub tool_name_map: HashMap<String, String>,
    /// Native reasoning effort for models that accept `additionalModelRequestFields`.
    /// Absent for legacy models, which keep the system-prompt thinking prefix.
    pub additional_model_request_fields: Option<AdditionalModelRequestFields>,
}

/// 转换错误
#[derive(Debug)]
pub enum ConversionError {
    UnsupportedModel(String),
    EmptyMessages,
}

impl std::fmt::Display for ConversionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConversionError::UnsupportedModel(model) => write!(f, "模型不支持: {}", model),
            ConversionError::EmptyMessages => write!(f, "消息列表为空"),
        }
    }
}

impl std::error::Error for ConversionError {}

/// 从 metadata.user_id 中提取 session UUID
///
/// 支持两种格式:
/// 1. 字符串格式: user_xxx_account__session_0b4445e1-f5be-49e1-87ce-62bbc28ad705
/// 2. JSON 格式: {"device_id":"...","account_uuid":"...","session_id":"UUID"}
///
/// 提取 session UUID 作为 conversationId
fn extract_session_id(user_id: &str) -> Option<String> {
    // 先尝试 JSON 解析
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(user_id)
        && let Some(session_id) = json.get("session_id").and_then(|v| v.as_str())
        && is_valid_uuid(session_id)
    {
        return Some(session_id.to_string());
    }

    // 回退到字符串格式: 查找 "session_" 后面的内容
    if let Some(pos) = user_id.find("session_") {
        let session_part = &user_id[pos + 8..]; // "session_" 长度为 8
        if session_part.len() >= 36 {
            let uuid_str = &session_part[..36];
            if is_valid_uuid(uuid_str) {
                return Some(uuid_str.to_string());
            }
        }
    }
    None
}

/// 简单验证 UUID 格式（36 字符，包含 4 个连字符）
fn is_valid_uuid(s: &str) -> bool {
    s.len() == 36 && s.chars().filter(|c| *c == '-').count() == 4
}

/// 收集历史消息中使用的所有工具名称
fn collect_history_tool_names(history: &[Message]) -> Vec<String> {
    let mut tool_names = Vec::new();

    for msg in history {
        if let Message::Assistant(assistant_msg) = msg
            && let Some(ref tool_uses) = assistant_msg.assistant_response_message.tool_uses
        {
            for tool_use in tool_uses {
                if !tool_names.contains(&tool_use.name) {
                    tool_names.push(tool_use.name.clone());
                }
            }
        }
    }

    tool_names
}

/// 为历史中使用但不在 tools 列表中的工具创建占位符定义
/// Kiro API 要求：历史消息中引用的工具必须在 currentMessage.tools 中有定义
fn create_placeholder_tool(name: &str) -> Tool {
    Tool {
        tool_specification: ToolSpecification {
            name: name.to_string(),
            description: "Tool used in conversation history".to_string(),
            input_schema: InputSchema::from_json(serde_json::json!({
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": true
            })),
        },
    }
}

/// 将 Anthropic 请求转换为 Kiro 请求
pub fn convert_request(req: &MessagesRequest) -> Result<ConversionResult, ConversionError> {
    // 1. 映射模型
    let model_id = map_model(&req.model)
        .ok_or_else(|| ConversionError::UnsupportedModel(req.model.clone()))?;

    // 2. 检查消息列表
    if req.messages.is_empty() {
        return Err(ConversionError::EmptyMessages);
    }

    // 2.5. 预处理 prefill：如果末尾是 assistant，静默丢弃并截断到最后一条 user
    // Claude 4.x 已弃用 assistant prefill，Kiro API 也不支持
    let messages: &[_] = if req.messages.last().is_some_and(|m| m.role != "user") {
        tracing::info!("检测到末尾 assistant 消息（prefill），静默丢弃");
        let last_user_idx = req
            .messages
            .iter()
            .rposition(|m| m.role == "user")
            .ok_or(ConversionError::EmptyMessages)?;
        &req.messages[..=last_user_idx]
    } else {
        &req.messages
    };

    // 3. 生成会话 ID 和代理 ID
    // 优先从 metadata.user_id 中提取 session UUID 作为 conversationId
    let conversation_id = req
        .metadata
        .as_ref()
        .and_then(|m| m.user_id.as_ref())
        .and_then(|user_id| extract_session_id(user_id))
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let agent_continuation_id = Uuid::new_v4().to_string();

    // 4. 确定触发类型
    let chat_trigger_type = determine_chat_trigger_type(req);

    // 5. 处理最后一条消息作为 current_message（经过 prefill 预处理，末尾必为 user）
    let last_message = messages.last().unwrap();
    let (text_content, images, tool_results) = process_message_content(&last_message.content)?;

    // 6. 转换工具定义（超长名称自动缩短并记录映射）
    let mut tool_name_map = HashMap::new();
    let mut tools = convert_tools(&req.tools, &mut tool_name_map);

    // 7. 构建历史消息（需要先构建，以便收集历史中使用的工具）
    let mut history = build_history(req, messages, &model_id, &mut tool_name_map)?;

    // 8. 验证并过滤 tool_use/tool_result 配对
    // 移除孤立的 tool_result（没有对应的 tool_use）
    // 同时返回孤立的 tool_use_id 集合，用于后续清理
    let (validated_tool_results, orphaned_tool_use_ids) =
        validate_tool_pairing(&history, &tool_results);

    // 9. 从历史中移除孤立的 tool_use（Kiro API 要求 tool_use 必须有对应的 tool_result）
    remove_orphaned_tool_uses(&mut history, &orphaned_tool_use_ids);

    // 10. 收集历史中使用的工具名称，为缺失的工具生成占位符定义
    // Kiro API 要求：历史消息中引用的工具必须在 tools 列表中有定义
    // 注意：Kiro 匹配工具名称时忽略大小写，所以这里也需要忽略大小写比较
    let history_tool_names = collect_history_tool_names(&history);
    let existing_tool_names: std::collections::HashSet<_> = tools
        .iter()
        .map(|t| t.tool_specification.name.to_lowercase())
        .collect();

    for tool_name in history_tool_names {
        if !existing_tool_names.contains(&tool_name.to_lowercase()) {
            tools.push(create_placeholder_tool(&tool_name));
        }
    }

    // 11. 构建 UserInputMessageContext
    let mut context = UserInputMessageContext::new();
    if !tools.is_empty() {
        context = context.with_tools(tools);
    }
    if !validated_tool_results.is_empty() {
        context = context.with_tool_results(validated_tool_results);
    }

    // 12. 构建当前消息
    // 保留文本内容，即使有工具结果也不丢弃用户文本
    let content = text_content;

    let mut user_input = UserInputMessage::new(content, &model_id)
        .with_context(context)
        .with_origin("AI_EDITOR");

    if !images.is_empty() {
        user_input = user_input.with_images(images);
    }

    let current_message = CurrentMessage::new(user_input);

    // 13. 构建 ConversationState
    let conversation_state = ConversationState::new(conversation_id)
        .with_agent_continuation_id(agent_continuation_id)
        .with_agent_task_type("vibe")
        .with_chat_trigger_type(chat_trigger_type)
        .with_current_message(current_message)
        .with_history(history);

    if !tool_name_map.is_empty() {
        tracing::info!("工具名称映射: {} 个超长名称已缩短", tool_name_map.len());
    }

    // Native effort is a real wire field. The `<thinking_mode>` prefix is only
    // for models that reject `additionalModelRequestFields`.
    let additional_model_request_fields = build_additional_model_request_fields(req, &model_id);

    Ok(ConversionResult {
        conversation_state,
        tool_name_map,
        additional_model_request_fields,
    })
}

/// 确定聊天触发类型
/// "AUTO" 模式可能会导致 400 Bad Request 错误
fn determine_chat_trigger_type(_req: &MessagesRequest) -> String {
    "MANUAL".to_string()
}

/// 处理消息内容，提取文本、图片和工具结果
fn process_message_content(
    content: &serde_json::Value,
) -> Result<(String, Vec<KiroImage>, Vec<ToolResult>), ConversionError> {
    let mut text_parts = Vec::new();
    let mut images = Vec::new();
    let mut tool_results = Vec::new();

    match content {
        serde_json::Value::String(s) => {
            text_parts.push(s.clone());
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Ok(block) = serde_json::from_value::<ContentBlock>(item.clone()) {
                    match block.block_type.as_str() {
                        "text" => {
                            if let Some(text) = block.text {
                                text_parts.push(text);
                            }
                        }
                        "image" => {
                            if let Some(source) = block.source
                                && let Some(format) = get_image_format(&source.media_type)
                            {
                                images.push(KiroImage::from_base64(format, source.data));
                            }
                        }
                        "tool_result" => {
                            if let Some(tool_use_id) = block.tool_use_id {
                                // tool_result 内容中可能夹带 image 块（例如读取图片文件的工具），
                                // 需一并提取，否则图片会被静默丢弃
                                let (result_content, result_images) =
                                    extract_tool_result_content(&block.content);
                                images.extend(result_images);
                                let is_error = block.is_error.unwrap_or(false);

                                let mut result = if is_error {
                                    ToolResult::error(&tool_use_id, result_content)
                                } else {
                                    ToolResult::success(&tool_use_id, result_content)
                                };
                                result.status =
                                    Some(if is_error { "error" } else { "success" }.to_string());

                                tool_results.push(result);
                            }
                        }
                        "tool_use" => {
                            // tool_use 在 assistant 消息中处理，这里忽略
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }

    Ok((text_parts.join("\n"), images, tool_results))
}

/// 从 media_type 获取图片格式
fn get_image_format(media_type: &str) -> Option<String> {
    match media_type {
        "image/jpeg" => Some("jpeg".to_string()),
        "image/png" => Some("png".to_string()),
        "image/gif" => Some("gif".to_string()),
        "image/webp" => Some("webp".to_string()),
        _ => None,
    }
}

/// 提取工具结果内容
///
/// 返回 (文本内容, 图片列表)。
///
/// tool_result 的 content 数组里除 text 块外，还可能包含 image 块——
/// 例如读取图片文件、渲染 PDF 页、浏览器截图这类工具的返回。Kiro 的
/// ToolResult 结构只承载文本，故此处把 image 块单独提出来，由调用方
/// 合并进 UserInputMessage.images 一起上送，避免图片被静默丢弃。
fn extract_tool_result_content(content: &Option<serde_json::Value>) -> (String, Vec<KiroImage>) {
    let mut images = Vec::new();
    let text = match content {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(arr)) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                    parts.push(text.to_string());
                    continue;
                }
                // 形如 {"type":"image","source":{"type":"base64","media_type":"image/png","data":"..."}}
                if item.get("type").and_then(|v| v.as_str()) == Some("image")
                    && let Some(source) = item.get("source")
                {
                    let media_type = source
                        .get("media_type")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let data = source.get("data").and_then(|v| v.as_str());
                    if let (Some(format), Some(data)) = (get_image_format(media_type), data) {
                        images.push(KiroImage::from_base64(format, data));
                    }
                }
            }
            parts.join("\n")
        }
        Some(v) => v.to_string(),
        None => String::new(),
    };
    (text, images)
}

/// 验证并过滤 tool_use/tool_result 配对
///
/// 收集所有 tool_use_id，验证 tool_result 是否匹配
/// 静默跳过孤立的 tool_use 和 tool_result，输出警告日志
///
/// # Arguments
/// * `history` - 历史消息引用
/// * `tool_results` - 当前消息中的 tool_result 列表
///
/// # Returns
/// 元组：(经过验证和过滤后的 tool_result 列表, 孤立的 tool_use_id 集合)
fn validate_tool_pairing(
    history: &[Message],
    tool_results: &[ToolResult],
) -> (Vec<ToolResult>, std::collections::HashSet<String>) {
    use std::collections::HashSet;

    // 1. 收集所有历史中的 tool_use_id
    let mut all_tool_use_ids: HashSet<String> = HashSet::new();
    // 2. 收集历史中已经有 tool_result 的 tool_use_id
    let mut history_tool_result_ids: HashSet<String> = HashSet::new();

    for msg in history {
        match msg {
            Message::Assistant(assistant_msg) => {
                if let Some(ref tool_uses) = assistant_msg.assistant_response_message.tool_uses {
                    for tool_use in tool_uses {
                        all_tool_use_ids.insert(tool_use.tool_use_id.clone());
                    }
                }
            }
            Message::User(user_msg) => {
                // 收集历史 user 消息中的 tool_results
                for result in &user_msg
                    .user_input_message
                    .user_input_message_context
                    .tool_results
                {
                    history_tool_result_ids.insert(result.tool_use_id.clone());
                }
            }
        }
    }

    // 3. 计算真正未配对的 tool_use_ids（排除历史中已配对的）
    let mut unpaired_tool_use_ids: HashSet<String> = all_tool_use_ids
        .difference(&history_tool_result_ids)
        .cloned()
        .collect();

    // 4. 过滤并验证当前消息的 tool_results
    let mut filtered_results = Vec::new();

    for result in tool_results {
        if unpaired_tool_use_ids.contains(&result.tool_use_id) {
            // 配对成功
            filtered_results.push(result.clone());
            unpaired_tool_use_ids.remove(&result.tool_use_id);
        } else if all_tool_use_ids.contains(&result.tool_use_id) {
            // tool_use 存在但已经在历史中配对过了，这是重复的 tool_result
            tracing::warn!(
                "跳过重复的 tool_result：该 tool_use 已在历史中配对，tool_use_id={}",
                result.tool_use_id
            );
        } else {
            // 孤立 tool_result - 找不到对应的 tool_use
            tracing::warn!(
                "跳过孤立的 tool_result：找不到对应的 tool_use，tool_use_id={}",
                result.tool_use_id
            );
        }
    }

    // 5. 检测真正孤立的 tool_use（有 tool_use 但在历史和当前消息中都没有 tool_result）
    for orphaned_id in &unpaired_tool_use_ids {
        tracing::warn!(
            "检测到孤立的 tool_use：找不到对应的 tool_result，将从历史中移除，tool_use_id={}",
            orphaned_id
        );
    }

    (filtered_results, unpaired_tool_use_ids)
}

/// 从历史消息中移除孤立的 tool_use
///
/// Kiro API 要求每个 tool_use 必须有对应的 tool_result，否则返回 400 Bad Request。
/// 此函数遍历历史中的 assistant 消息，移除没有对应 tool_result 的 tool_use。
///
/// # Arguments
/// * `history` - 可变的历史消息列表
/// * `orphaned_ids` - 需要移除的孤立 tool_use_id 集合
fn remove_orphaned_tool_uses(
    history: &mut [Message],
    orphaned_ids: &std::collections::HashSet<String>,
) {
    if orphaned_ids.is_empty() {
        return;
    }

    for msg in history.iter_mut() {
        if let Message::Assistant(assistant_msg) = msg
            && let Some(ref mut tool_uses) = assistant_msg.assistant_response_message.tool_uses
        {
            let original_len = tool_uses.len();
            tool_uses.retain(|tu| !orphaned_ids.contains(&tu.tool_use_id));

            // 如果移除后为空，设置为 None
            if tool_uses.is_empty() {
                assistant_msg.assistant_response_message.tool_uses = None;
            } else if tool_uses.len() != original_len {
                tracing::debug!(
                    "从 assistant 消息中移除了 {} 个孤立的 tool_use",
                    original_len - tool_uses.len()
                );
            }
        }
    }
}

/// Kiro API 工具名称最大长度限制
const TOOL_NAME_MAX_LEN: usize = 63;

/// 生成确定性短名称：截断前缀 + "_" + 8 位 SHA256 hex
fn shorten_tool_name(name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    let hash_hex = format!("{:x}", hasher.finalize());
    let hash_suffix = &hash_hex[..8];
    // 54 prefix + 1 underscore + 8 hash = 63
    let prefix_max = TOOL_NAME_MAX_LEN - 1 - 8;
    let prefix = match name.char_indices().nth(prefix_max) {
        Some((idx, _)) => &name[..idx],
        None => name,
    };
    format!("{}_{}", prefix, hash_suffix)
}

/// 如果名称超长则缩短，并记录映射（short → original）
fn map_tool_name(name: &str, tool_name_map: &mut HashMap<String, String>) -> String {
    if name.len() <= TOOL_NAME_MAX_LEN {
        return name.to_string();
    }
    let short = shorten_tool_name(name);
    tool_name_map.insert(short.clone(), name.to_string());
    short
}

/// 转换工具定义
fn convert_tools(
    tools: &Option<Vec<super::types::Tool>>,
    tool_name_map: &mut HashMap<String, String>,
) -> Vec<Tool> {
    let Some(tools) = tools else {
        return Vec::new();
    };

    tools
        .iter()
        .map(|t| {
            let mut description = t.description.clone();

            // 对 Write/Edit 工具追加自定义描述后缀
            let suffix = match t.name.as_str() {
                "Write" => WRITE_TOOL_DESCRIPTION_SUFFIX,
                "Edit" => EDIT_TOOL_DESCRIPTION_SUFFIX,
                _ => "",
            };
            if !suffix.is_empty() {
                description.push('\n');
                description.push_str(suffix);
            }

            // 限制描述长度为 10000 字符（安全截断 UTF-8，单次遍历）
            let description = match description.char_indices().nth(10000) {
                Some((idx, _)) => description[..idx].to_string(),
                None => description,
            };

            Tool {
                tool_specification: ToolSpecification {
                    name: map_tool_name(&t.name, tool_name_map),
                    description,
                    input_schema: InputSchema::from_json(normalize_json_schema(serde_json::json!(
                        t.input_schema
                    ))),
                },
            }
        })
        .collect()
}

/// Models that accept native `additionalModelRequestFields` effort.
///
/// Official v0.9.9 also returns true for GPT-5.6, Grok 4.7, and custom backends.
/// This fork does not map those models and has no `custom_models` module, so
/// they are not included.
pub(crate) fn model_supports_native_reasoning(model_id: &str) -> bool {
    let m = model_id.to_ascii_lowercase();
    matches!(
        m.as_str(),
        "claude-opus-4.6" | "claude-opus-4.7" | "claude-opus-4.8" | "claude-sonnet-4.6"
    ) || m.contains("fable-5")
        || m.contains("mythos-5")
        || m.contains("sonnet-5")
        || m.contains("opus-5")
        || m.contains("haiku-5")
        || m.contains("claude-5")
}

/// Whether this request should send native reasoning controls.
///
/// Opus 4.6 only accepts `output_config` for adaptive thinking. Enabled mode
/// on that model stays on the legacy prompt prefix.
fn native_reasoning_requested(req: &MessagesRequest, model_id: &str) -> bool {
    if model_id == "claude-opus-4.6" {
        return req
            .thinking
            .as_ref()
            .is_some_and(|t| t.thinking_type == "adaptive");
    }
    req.thinking.as_ref().is_some_and(|t| t.is_enabled())
        || req
            .output_config
            .as_ref()
            .is_some_and(|oc| !oc.effort.trim().is_empty())
}

/// Map Anthropic `thinking.budget_tokens` onto an effort tier.
pub(crate) fn effort_from_budget_tokens(tokens: i32) -> &'static str {
    match tokens {
        i32::MIN..=4_000 => "low",
        4_001..=16_000 => "medium",
        16_001..=64_000 => "high",
        _ => "xhigh",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffortTier {
    None,
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl EffortTier {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "xhigh" | "x-high" | "x_high" => Some(Self::XHigh),
            "max" => Some(Self::Max),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
        }
    }
}

fn model_supports_xhigh_effort(model_id: &str) -> bool {
    let model = model_id.to_ascii_lowercase();
    if model.contains("opus-4.7")
        || model.contains("opus-4.8")
        || model.contains("fable-5")
        || model.contains("mythos-5")
        || model.contains("claude-5")
    {
        return true;
    }
    !matches!(
        model.as_str(),
        "claude-opus-4.6"
            | "claude-sonnet-4.6"
            | "claude-opus-4.5"
            | "claude-sonnet-4.5"
            | "claude-haiku-4.5"
    )
}

fn normalize_effort_for_model(model_id: &str, raw_effort: &str) -> Option<String> {
    let trimmed = raw_effort.trim();
    if trimmed.is_empty() {
        return None;
    }
    let requested = match EffortTier::parse(trimmed) {
        Some(tier) => tier,
        None => {
            tracing::debug!(
                model_id = %model_id,
                effort = %trimmed,
                fallback_effort = EffortTier::High.as_str(),
                "falling back unsupported output_config.effort"
            );
            return Some(EffortTier::High.as_str().to_string());
        }
    };
    // `none` is a GPT reasoning tier. This fork has no GPT effort models, so
    // it maps to high. Older Claude models reject `xhigh`.
    let normalized = if requested == EffortTier::None
        || (requested == EffortTier::XHigh && !model_supports_xhigh_effort(model_id))
    {
        EffortTier::High
    } else {
        requested
    };
    if normalized != requested || normalized.as_str() != trimmed {
        tracing::debug!(
            model_id = %model_id,
            effort = %trimmed,
            normalized_effort = normalized.as_str(),
            "normalized output_config.effort for model"
        );
    }
    Some(normalized.as_str().to_string())
}

fn select_native_reasoning_effort(req: &MessagesRequest, model_id: &str) -> String {
    let raw = req
        .output_config
        .as_ref()
        .map(|oc| oc.effort.trim().to_string())
        .filter(|e| !e.is_empty())
        .or_else(|| {
            req.thinking
                .as_ref()
                .filter(|t| t.is_enabled())
                .map(|t| effort_from_budget_tokens(t.budget_tokens).to_string())
        })
        .unwrap_or_else(|| "high".to_string());
    normalize_effort_for_model(model_id, &raw).unwrap_or_else(|| "high".to_string())
}

fn build_additional_model_request_fields(
    req: &MessagesRequest,
    model_id: &str,
) -> Option<AdditionalModelRequestFields> {
    if req
        .thinking
        .as_ref()
        .is_some_and(|t| t.thinking_type == "disabled")
    {
        return None;
    }
    if !model_supports_native_reasoning(model_id) {
        if let Some(oc) = &req.output_config
            && !oc.effort.trim().is_empty()
        {
            tracing::debug!(
                model_id = %model_id,
                "skipping unsupported reasoning effort for model"
            );
        }
        return None;
    }
    if !native_reasoning_requested(req, model_id) {
        return None;
    }
    let effort = select_native_reasoning_effort(req, model_id);
    Some(AdditionalModelRequestFields {
        output_config: Some(KiroOutputConfig { effort }),
        reasoning: None,
    })
}

/// 生成 thinking 标签前缀。
///
/// 请求实际带上原生 `additionalModelRequestFields` 时不再重复注入前缀。
/// Opus 4.6 的 enabled 模式上游不接受原生 effort，仍走这段 legacy 前缀。
fn generate_thinking_prefix(req: &MessagesRequest, model_id: &str) -> Option<String> {
    if build_additional_model_request_fields(req, model_id).is_some() {
        return None;
    }
    if let Some(t) = &req.thinking {
        if t.thinking_type == "adaptive"
            || (t.thinking_type == "enabled" && model_supports_native_reasoning(model_id))
        {
            let effort = select_native_reasoning_effort(req, model_id);
            return Some(format!(
                "<thinking_mode>adaptive</thinking_mode><thinking_effort>{}</thinking_effort>",
                effort
            ));
        } else if t.thinking_type == "enabled" {
            return Some(format!(
                "<thinking_mode>enabled</thinking_mode><max_thinking_length>{}</max_thinking_length>",
                t.budget_tokens
            ));
        }
    }
    None
}

/// 上游模型是否把已结束回合的 thinking 留在上下文里。
///
/// Opus 4.5+、Sonnet 4.6+、Haiku 5+，以及 5 代及以后的家族默认保留。
/// 更早的模型和未识别的 id 只在当前工具循环里回放 reasoning。
fn model_keeps_prior_thinking(model_id: &str) -> bool {
    let id = model_id.trim().to_ascii_lowercase();
    let Some(rest) = id.strip_prefix("claude-") else {
        return false;
    };
    let (family, version) = rest.split_once('-').unwrap_or((rest, ""));
    let mut numbers = version
        .split(['.', '-'])
        .map_while(|part| part.parse::<u32>().ok());
    let major = numbers.next();
    let minor = numbers.next().unwrap_or(0);
    if let Ok(generation) = family.parse::<u32>() {
        return generation >= 5;
    }
    match (family, major) {
        ("opus", Some(m)) => (m, minor) >= (4, 5),
        ("sonnet", Some(m)) => (m, minor) >= (4, 6),
        ("haiku", Some(m)) => m >= 5,
        (_, Some(m)) => m >= 5,
        (_, None) => false,
    }
}

/// 已结束回合里的 assistant 消息条数。
///
/// 回合从最后一条带非 tool_result 内容的 user 消息开始。它之前的 assistant
/// 属于已结束回合，之后的属于还在工具循环里的当前回合。
fn finished_assistant_turns(messages: &[super::types::Message]) -> usize {
    let starts_turn = |m: &super::types::Message| {
        m.role == "user"
            && match &m.content {
                serde_json::Value::String(s) => !s.trim().is_empty(),
                serde_json::Value::Array(blocks) => {
                    blocks
                        .iter()
                        .any(|b| match b.get("type").and_then(|v| v.as_str()) {
                            Some("tool_result") => false,
                            Some("text") => b
                                .get("text")
                                .and_then(|v| v.as_str())
                                .is_some_and(|t| !t.trim().is_empty()),
                            _ => true,
                        })
                }
                _ => false,
            }
    };
    match messages.iter().rposition(starts_turn) {
        Some(boundary) => messages[..boundary]
            .iter()
            .filter(|m| m.role == "assistant")
            .count(),
        None => 0,
    }
}

/// 检查内容是否已包含thinking标签
fn has_thinking_tags(content: &str) -> bool {
    content.contains("<thinking_mode>") || content.contains("<max_thinking_length>")
}

/// 构建历史消息
///
/// # Arguments
/// * `req` - 原始请求，用于读取 `system`、`thinking` 等配置字段
/// * `messages` - 经过 prefill 预处理的消息切片，末尾必定是 user 消息。
///   注意：该切片与 `req.messages` 可能不同（prefill 时会截断末尾的 assistant 消息），
///   调用方应始终使用此参数而非 `req.messages`。
/// * `model_id` - 已映射的 Kiro 模型 ID
fn build_history(
    req: &MessagesRequest,
    messages: &[super::types::Message],
    model_id: &str,
    tool_name_map: &mut HashMap<String, String>,
) -> Result<Vec<Message>, ConversionError> {
    let mut history = Vec::new();

    // 生成thinking前缀（如果需要）
    let thinking_prefix = generate_thinking_prefix(req, model_id);

    // 1. 处理系统消息
    if let Some(ref system) = req.system {
        let system_content: String = system
            .iter()
            .map(|s| s.text.clone())
            .collect::<Vec<_>>()
            .join("\n");

        if !system_content.is_empty() {
            // 特征清洗开启时：剥离 Claude Code 身份特征句，且不再追加反代注入的分块写入策略
            let system_content = if sanitize_system_prompt_enabled() {
                sanitize_claude_code_identity(&system_content).into_owned()
            } else {
                format!("{}\n{}", system_content, SYSTEM_CHUNKED_POLICY)
            };

            // 注入thinking标签到系统消息最前面（如果需要且不存在）
            let final_content = if let Some(ref prefix) = thinking_prefix {
                if !has_thinking_tags(&system_content) {
                    format!("{}\n{}", prefix, system_content)
                } else {
                    system_content
                }
            } else {
                system_content
            };

            // 系统消息作为 user + assistant 配对
            let user_msg = HistoryUserMessage::new(final_content, model_id);
            history.push(Message::User(user_msg));

            let assistant_msg = HistoryAssistantMessage::new("I will follow these instructions.");
            history.push(Message::Assistant(assistant_msg));
        }
    } else if let Some(ref prefix) = thinking_prefix {
        // 没有系统消息但有thinking配置，插入新的系统消息
        let user_msg = HistoryUserMessage::new(prefix.clone(), model_id);
        history.push(Message::User(user_msg));

        let assistant_msg = HistoryAssistantMessage::new("I will follow these instructions.");
        history.push(Message::Assistant(assistant_msg));
    }

    // 2. 处理常规消息历史
    // 最后一条消息作为 currentMessage，不加入历史
    // 经过 prefill 预处理后，messages 末尾必定是 user，故直接截掉最后一条即可
    let history_end_index = messages.len().saturating_sub(1);

    // 不保留旧回合 thinking 的模型，序号小于 finished_turns 的 assistant 丢掉 reasoning。
    // 没有 compaction purpose，所有转换都按 Generate 处理。
    let finished_turns = if model_keeps_prior_thinking(model_id) {
        0
    } else {
        finished_assistant_turns(&req.messages)
    };
    let mut assistant_ordinal = 0usize;
    let mut buffer_keeps_thinking = true;

    // 收集并配对消息
    let mut user_buffer: Vec<&super::types::Message> = Vec::new();
    let mut assistant_buffer: Vec<&super::types::Message> = Vec::new();

    for msg in messages.iter().take(history_end_index) {
        if msg.role == "user" {
            // 先处理累积的 assistant 消息
            if !assistant_buffer.is_empty() {
                let merged = merge_assistant_messages(
                    &assistant_buffer,
                    tool_name_map,
                    buffer_keeps_thinking,
                )?;
                history.push(Message::Assistant(merged));
                assistant_buffer.clear();
            }
            user_buffer.push(msg);
        } else if msg.role == "assistant" {
            // 先处理累积的 user 消息
            if !user_buffer.is_empty() {
                let merged_user = merge_user_messages(&user_buffer, model_id)?;
                history.push(Message::User(merged_user));
                user_buffer.clear();
            }
            // 连续 assistant 之间没有 user，按该组第一条判定。
            if assistant_buffer.is_empty() {
                buffer_keeps_thinking = assistant_ordinal >= finished_turns;
            }
            assistant_ordinal += 1;
            // 累积 assistant 消息（支持连续多条）
            assistant_buffer.push(msg);
        }
    }

    // 处理末尾累积的 assistant 消息
    if !assistant_buffer.is_empty() {
        let merged =
            merge_assistant_messages(&assistant_buffer, tool_name_map, buffer_keeps_thinking)?;
        history.push(Message::Assistant(merged));
    }

    // 处理结尾的孤立 user 消息
    if !user_buffer.is_empty() {
        let merged_user = merge_user_messages(&user_buffer, model_id)?;
        history.push(Message::User(merged_user));

        // 自动配对一个 "OK" 的 assistant 响应
        let auto_assistant = HistoryAssistantMessage::new("OK");
        history.push(Message::Assistant(auto_assistant));
    }

    Ok(history)
}

/// 合并多个 user 消息
fn merge_user_messages(
    messages: &[&super::types::Message],
    model_id: &str,
) -> Result<HistoryUserMessage, ConversionError> {
    let mut content_parts = Vec::new();
    let mut all_images = Vec::new();
    let mut all_tool_results = Vec::new();

    for msg in messages {
        let (text, images, tool_results) = process_message_content(&msg.content)?;
        if !text.is_empty() {
            content_parts.push(text);
        }
        all_images.extend(images);
        all_tool_results.extend(tool_results);
    }

    let content = content_parts.join("\n");
    // 保留文本内容，即使有工具结果也不丢弃用户文本
    let mut user_msg = UserMessage::new(&content, model_id);

    if !all_images.is_empty() {
        user_msg = user_msg.with_images(all_images);
    }

    if !all_tool_results.is_empty() {
        let mut ctx = UserInputMessageContext::new();
        ctx = ctx.with_tool_results(all_tool_results);
        user_msg = user_msg.with_context(ctx);
    }

    Ok(HistoryUserMessage {
        user_input_message: user_msg,
    })
}

/// Select at most one complete reasoning block for the single-value wire field.
///
/// This is deliberately conservative: unsigned or placeholder signatures cannot
/// be authenticated, and a partial subset of an interleaved reasoning turn is
/// unsafe. Count *all* reasoning blocks across consecutive assistant messages,
/// not just valid candidates, so an unsigned block cannot be hidden by a later
/// signed one.
///
/// `keep_thinking` is false for a finished turn on a model that does not keep
/// prior thinking. This fork has no compaction purpose, so every conversion is
/// treated as Generate and the only gate is `keep_thinking`.
fn history_reasoning_content(
    messages: &[&super::types::Message],
    keep_thinking: bool,
) -> Option<KiroReasoningContent> {
    if !keep_thinking {
        return None;
    }
    let mut blocks = messages
        .iter()
        .filter_map(|m| m.content.as_array())
        .flatten()
        .filter(|b| {
            matches!(
                b.get("type").and_then(|v| v.as_str()),
                Some("thinking" | "redacted_thinking")
            )
        });
    let block = blocks.next()?;
    if blocks.next().is_some() {
        return None;
    }
    match block.get("type")?.as_str()? {
        "thinking" => {
            let text = block.get("thinking")?.as_str()?;
            let signature = block.get("signature")?.as_str()?;
            if text.is_empty()
                || signature.trim().is_empty()
                || signature.trim() == super::stream::THINKING_SIGNATURE_PLACEHOLDER
            {
                return None;
            }
            Some(KiroReasoningContent::ReasoningText {
                text: text.to_owned(),
                signature: Some(signature.to_owned()),
            })
        }
        "redacted_thinking" => {
            use base64::Engine;
            let data = block.get("data")?.as_str()?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(data)
                .ok()?;
            if decoded.is_empty() {
                return None;
            }
            Some(KiroReasoningContent::RedactedContent(data.to_owned()))
        }
        _ => None,
    }
}

/// Convert history without presenting reasoning as assistant answer text.
fn convert_assistant_message(
    msg: &super::types::Message,
    tool_name_map: &mut HashMap<String, String>,
    keep_thinking: bool,
) -> Result<HistoryAssistantMessage, ConversionError> {
    // Keep text segments in order; native reasoning is carried separately.
    let mut segments: Vec<String> = Vec::new();
    // 连续的 text 块直接拼接（引用等会把一段话拆成多个 text 块）
    let mut text_run = String::new();
    let mut dropped_thinking = 0usize;
    let mut dropped_redacted = 0usize;
    let mut tool_uses = Vec::new();

    match &msg.content {
        serde_json::Value::String(s) => {
            text_run = s.clone();
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Ok(block) = serde_json::from_value::<ContentBlock>(item.clone()) {
                    match block.block_type.as_str() {
                        "thinking" => {
                            if !text_run.is_empty() {
                                segments.push(std::mem::take(&mut text_run));
                            }
                            dropped_thinking += 1;
                        }
                        "redacted_thinking" => {
                            if !text_run.is_empty() {
                                segments.push(std::mem::take(&mut text_run));
                            }
                            dropped_redacted += 1;
                        }
                        "text" => {
                            if let Some(text) = block.text {
                                text_run.push_str(&text);
                            }
                        }
                        "tool_use" => {
                            if let (Some(id), Some(name)) = (block.id, block.name) {
                                let input = block.input.unwrap_or(serde_json::json!({}));
                                let mapped_name = map_tool_name(&name, tool_name_map);
                                tool_uses
                                    .push(ToolUseEntry::new(id, mapped_name).with_input(input));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }

    if !text_run.is_empty() {
        segments.push(text_run);
    }
    // 注意: Kiro API 要求 content 字段不能为空，当只有 tool_use（或 thinking 被丢掉）时需要占位符
    let final_content = if segments.is_empty()
        && (!tool_uses.is_empty() || dropped_thinking > 0 || dropped_redacted > 0)
    {
        " ".to_string()
    } else {
        segments.join("\n\n")
    };

    let mut assistant = AssistantMessage::new(final_content);
    assistant.reasoning_content = history_reasoning_content(&[msg], keep_thinking);
    if !tool_uses.is_empty() {
        assistant = assistant.with_tool_uses(tool_uses);
    }

    Ok(HistoryAssistantMessage {
        assistant_response_message: assistant,
    })
}

/// 合并多个连续的 assistant 消息为一条
/// 用于处理网络不稳定时产生的连续 assistant 消息（Issue #79）
fn merge_assistant_messages(
    messages: &[&super::types::Message],
    tool_name_map: &mut HashMap<String, String>,
    keep_thinking: bool,
) -> Result<HistoryAssistantMessage, ConversionError> {
    assert!(!messages.is_empty());
    if messages.len() == 1 {
        return convert_assistant_message(messages[0], tool_name_map, keep_thinking);
    }

    let mut all_tool_uses: Vec<ToolUseEntry> = Vec::new();
    let mut content_parts: Vec<String> = Vec::new();

    for msg in messages {
        let converted = convert_assistant_message(msg, tool_name_map, keep_thinking)?;
        let am = converted.assistant_response_message;
        if !am.content.trim().is_empty() {
            content_parts.push(am.content);
        }
        if let Some(tus) = am.tool_uses {
            all_tool_uses.extend(tus);
        }
    }

    let content = if content_parts.is_empty() {
        " ".to_string()
    } else {
        content_parts.join("\n\n")
    };

    let mut assistant = AssistantMessage::new(content);
    assistant.reasoning_content = history_reasoning_content(messages, keep_thinking);
    if !all_tool_uses.is_empty() {
        assistant = assistant.with_tool_uses(all_tool_uses);
    }
    Ok(HistoryAssistantMessage {
        assistant_response_message: assistant,
    })
}

#[cfg(test)]
mod tests {

    // ---- system prompt 特征清洗测试 ----

    #[test]
    fn sanitize_removes_identity_lines_keeps_order() {
        let input = "You are an interactive agent that helps users.\n\nYou are Claude Code, Anthropic's official CLI for Claude.\nKeep semantic instructions verbatim.";
        let out = sanitize_claude_code_identity(input);
        assert_eq!(
            out.as_ref(),
            "You are an interactive agent that helps users.\n\nKeep semantic instructions verbatim."
        );
    }

    #[test]
    fn sanitize_collapses_double_blank_after_removal() {
        let input = "A\n\nYou are Claude Code, official.\n\nB";
        let out = sanitize_claude_code_identity(input);
        assert_eq!(out.as_ref(), "A\n\nB");
    }

    #[test]
    fn sanitize_multiple_hit_lines_and_standalone_substring() {
        // 多行命中 + 单独 "Claude Code, " 子串命中
        let input = "line1\nYou are Claude Code, Anthropic's official CLI for Claude.\nmid\nThe Claude Code, harness adds this\nlast";
        let out = sanitize_claude_code_identity(input);
        assert_eq!(out.as_ref(), "line1\nmid\nlast");
    }

    #[test]
    fn sanitize_gate_follows_switch_and_keeps_zero_copy_when_off() {
        set_sanitize_system_prompt(false);
        let hit = "You are Claude Code, ...";
        // 关闭时原样返回（借用零拷贝），即便含特征句
        assert!(matches!(
            sanitize_system_text_for_upstream(hit),
            std::borrow::Cow::Borrowed(_)
        ));
        set_sanitize_system_prompt(true);
        let out = sanitize_system_text_for_upstream(hit);
        assert_eq!(out.as_ref(), "");
        set_sanitize_system_prompt(false);
    }

    #[test]
    fn build_history_skips_chunked_policy_when_sanitized() {
        let body: MessagesRequest = serde_json::from_value(serde_json::json!({
            "model": "claude-opus-4-8",
            "max_tokens": 16,
            "system": [{ "type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude." }],
            "messages": [{ "role": "user", "content": "hello" }]
        }))
        .unwrap();
        // 关闭：客户端 system 原文透传（含特征句），语义指令不受影响
        set_sanitize_system_prompt(false);
        let off = convert_request(&body).unwrap();
        let wire_off = serde_json::to_string(&off.conversation_state).unwrap();
        assert!(wire_off.contains("official CLI"));
        // 开启：特征句被剥离，policy 不再注入
        set_sanitize_system_prompt(true);
        let on = convert_request(&body).unwrap();
        let wire_on = serde_json::to_string(&on.conversation_state).unwrap();
        assert!(!wire_on.contains("official CLI"));
        assert!(!wire_on.contains("always comply silently"));
        set_sanitize_system_prompt(false);
    }

    #[test]
    fn sanitize_noop_without_feature_is_borrowed() {
        let plain = "普通系统提示词，不含任何客户端特征。";
        let miss = sanitize_claude_code_identity(plain);
        assert!(matches!(miss, std::borrow::Cow::Borrowed(_)));
        assert_eq!(miss.as_ref(), plain);
    }

    #[test]
    fn sanitize_toggle_roundtrip() {
        // 默认关闭：build_history 走 SYSTEM_CHUNKED_POLICY 追加分支
        set_sanitize_system_prompt(false);
        assert!(!sanitize_system_prompt_enabled());
        set_sanitize_system_prompt(true);
        assert!(sanitize_system_prompt_enabled());
        // 复原全局状态，避免影响同文件其他用例
        set_sanitize_system_prompt(false);
    }
    use super::*;

    #[test]
    fn test_map_model_sonnet() {
        for (model, expected) in [
            ("claude-sonnet-4-5-20250929", "claude-sonnet-4.5"),
            ("claude-sonnet-4.5", "claude-sonnet-4.5"),
            ("claude-sonnet-4-6", "claude-sonnet-4.6"),
            ("claude-sonnet-4.6", "claude-sonnet-4.6"),
        ] {
            assert_eq!(map_model(model), Some(expected.to_string()), "{model}");
        }
    }

    #[test]
    fn test_map_model_opus() {
        for (model, expected) in [
            ("claude-opus-4-5-20251101", "claude-opus-4.5"),
            ("claude-opus-4.5", "claude-opus-4.5"),
            ("claude-opus-4-6", "claude-opus-4.6"),
            ("claude-opus-4.6", "claude-opus-4.6"),
            ("claude-opus-4-7", "claude-opus-4.7"),
            ("claude-opus-4.7", "claude-opus-4.7"),
        ] {
            assert_eq!(map_model(model), Some(expected.to_string()), "{model}");
        }
    }

    #[test]
    fn test_map_model_haiku() {
        assert!(
            map_model("claude-haiku-4-20250514")
                .unwrap()
                .contains("haiku")
        );
    }

    #[test]
    fn test_map_model_unsupported() {
        for model in [
            "gpt-4",
            "claude-sonnet-4",
            "claude-sonnet-4-20250514",
            "claude-3-5-sonnet-20241022",
            "claude-opus-4",
            "claude-opus-4-20250514",
        ] {
            assert_eq!(map_model(model), None, "{model}");
        }
    }

    #[test]
    fn test_map_model_thinking_suffix_sonnet() {
        // thinking 后缀不应影响 sonnet 模型映射
        let result = map_model("claude-sonnet-4-5-20250929-thinking");
        assert_eq!(result, Some("claude-sonnet-4.5".to_string()));
    }

    #[test]
    fn test_map_model_thinking_suffix_opus_4_5() {
        // thinking 后缀不应影响 opus 4.5 模型映射
        let result = map_model("claude-opus-4-5-20251101-thinking");
        assert_eq!(result, Some("claude-opus-4.5".to_string()));
    }

    #[test]
    fn test_map_model_thinking_suffix_opus_4_6() {
        // thinking 后缀不应影响 opus 4.6 模型映射
        let result = map_model("claude-opus-4-6-thinking");
        assert_eq!(result, Some("claude-opus-4.6".to_string()));
    }

    #[test]
    fn test_map_model_sonnet_5_5() {
        for name in [
            "claude-sonnet-5-5",
            "claude-sonnet-5.5",
            "claude-sonnet-5-5-thinking",
            "claude-sonnet-5.5-20260928",
        ] {
            assert_eq!(
                map_model(name),
                Some("claude-sonnet-5.5".to_string()),
                "{name} should map to claude-sonnet-5.5"
            );
        }
        assert_eq!(get_context_window_size("claude-sonnet-5-5"), 1_000_000);
        // sonnet-5 不应被 5.5 分支吞掉
        assert_eq!(
            map_model("claude-sonnet-5"),
            Some("claude-sonnet-5".to_string())
        );
    }

    #[test]
    fn test_map_model_sonnet_5() {
        assert_eq!(
            map_model("claude-sonnet-5"),
            Some("claude-sonnet-5".to_string())
        );
        assert_eq!(
            map_model("claude-sonnet-5-thinking"),
            Some("claude-sonnet-5".to_string())
        );
        assert_eq!(get_context_window_size("claude-sonnet-5"), 1_000_000);
        // sonnet-4-5 不应误匹配为 sonnet-5
        assert_eq!(
            map_model("claude-sonnet-4-5-20250929"),
            Some("claude-sonnet-4.5".to_string())
        );
    }

    #[test]
    fn test_map_model_fable_5_1() {
        // Anthropic 侧连字符形式（客户端实际发送的名字）
        assert_eq!(
            map_model("claude-fable-5-1"),
            Some("claude-fable-5.1".to_string())
        );
        // Kiro 侧点号形式
        assert_eq!(
            map_model("claude-fable-5.1"),
            Some("claude-fable-5.1".to_string())
        );
        // thinking 后缀不影响映射
        assert_eq!(
            map_model("claude-fable-5-1-thinking"),
            Some("claude-fable-5.1".to_string())
        );
        assert_eq!(get_context_window_size("claude-fable-5-1"), 1_000_000);
        // fable 分支不应影响其他系列
        assert_eq!(
            map_model("claude-opus-5"),
            Some("claude-opus-5".to_string())
        );
    }

    #[test]
    fn test_opus_55_mapping_and_outbound_model() {
        for model in [
            "claude-opus-5-5",
            "claude-opus-5.5",
            "claude-opus-5-5-thinking",
            "claude-opus-5.5-thinking",
            "claude-opus-5.5-20260922",
        ] {
            assert_eq!(map_model(model).as_deref(), Some("claude-opus-5.5"));
            assert_eq!(get_context_window_size(model), 1_000_000);
            let request: MessagesRequest = serde_json::from_value(serde_json::json!({
                "model": model, "max_tokens": 1024,
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .unwrap();
            let converted = convert_request(&request).unwrap();
            let wire = serde_json::to_value(&converted.conversation_state).unwrap();
            assert_eq!(
                wire["currentMessage"]["userInputMessage"]["modelId"],
                "claude-opus-5.5"
            );
        }
        for model in [
            "claude-opus-5-6",
            "claude-opus-5.6",
            "claude-opus-5-50",
            "claude-opus-50",
        ] {
            assert_eq!(map_model(model), None);
        }
        // opus-5 不应被 5.5 分支吞掉
        assert_eq!(
            map_model("claude-opus-5"),
            Some("claude-opus-5".to_string())
        );
    }

    #[test]
    fn test_map_model_opus_5() {
        assert_eq!(
            map_model("claude-opus-5"),
            Some("claude-opus-5".to_string())
        );
        assert_eq!(
            map_model("claude-opus-5-thinking"),
            Some("claude-opus-5".to_string())
        );
        assert_eq!(get_context_window_size("claude-opus-5"), 1_000_000);
        // opus-4-5 不应误匹配为 opus-5
        assert_eq!(
            map_model("claude-opus-4-5-20251101"),
            Some("claude-opus-4.5".to_string())
        );
    }

    #[test]
    fn test_map_model_opus_4_8() {
        assert_eq!(
            map_model("claude-opus-4-8"),
            Some("claude-opus-4.8".to_string())
        );
        assert_eq!(
            map_model("claude-opus-4-8-thinking"),
            Some("claude-opus-4.8".to_string())
        );
        assert_eq!(get_context_window_size("claude-opus-4-8"), 1_000_000);
    }

    #[test]
    fn test_map_model_thinking_suffix_haiku() {
        // thinking 后缀不应影响 haiku 模型映射
        let result = map_model("claude-haiku-4-5-20251001-thinking");
        assert_eq!(result, Some("claude-haiku-4.5".to_string()));
    }

    #[test]
    fn test_determine_chat_trigger_type() {
        // 无工具时返回 MANUAL
        let req = MessagesRequest {
            model: "claude-sonnet-4-5-20250929".to_string(),
            max_tokens: 1024,
            messages: vec![],
            stream: false,
            system: None,
            tools: None,
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
        };
        assert_eq!(determine_chat_trigger_type(&req), "MANUAL");
    }

    #[test]
    fn test_collect_history_tool_names() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 创建包含工具使用的历史消息
        let mut assistant_msg = AssistantMessage::new("I'll read the file.");
        assistant_msg = assistant_msg.with_tool_uses(vec![
            ToolUseEntry::new("tool-1", "read")
                .with_input(serde_json::json!({"path": "/test.txt"})),
            ToolUseEntry::new("tool-2", "write")
                .with_input(serde_json::json!({"path": "/out.txt"})),
        ]);

        let history = vec![
            Message::User(HistoryUserMessage::new(
                "Read the file",
                "claude-sonnet-4.5",
            )),
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg,
            }),
        ];

        let tool_names = collect_history_tool_names(&history);
        assert_eq!(tool_names.len(), 2);
        assert!(tool_names.contains(&"read".to_string()));
        assert!(tool_names.contains(&"write".to_string()));
    }

    #[test]
    fn test_create_placeholder_tool() {
        let tool = create_placeholder_tool("my_custom_tool");

        assert_eq!(tool.tool_specification.name, "my_custom_tool");
        assert!(!tool.tool_specification.description.is_empty());

        // 验证 JSON 序列化正确
        let json = serde_json::to_string(&tool).unwrap();
        assert!(json.contains("\"name\":\"my_custom_tool\""));
    }

    #[test]
    fn test_shorten_tool_name_deterministic() {
        let long_name =
            "mcp__some_very_long_server_name__some_very_long_tool_name_that_exceeds_limit";
        assert!(long_name.len() > TOOL_NAME_MAX_LEN);

        let short1 = shorten_tool_name(long_name);
        let short2 = shorten_tool_name(long_name);
        assert_eq!(short1, short2, "相同输入应产生相同的短名称");
        assert!(
            short1.len() <= TOOL_NAME_MAX_LEN,
            "短名称长度应 <= 63，实际 {}",
            short1.len()
        );
    }

    #[test]
    fn test_shorten_tool_name_uniqueness() {
        let name_a = "mcp__server_alpha__tool_name_that_is_very_long_and_exceeds_the_limit_a";
        let name_b = "mcp__server_alpha__tool_name_that_is_very_long_and_exceeds_the_limit_b";
        let short_a = shorten_tool_name(name_a);
        let short_b = shorten_tool_name(name_b);
        assert_ne!(short_a, short_b, "不同输入应产生不同的短名称");
    }

    #[test]
    fn test_map_tool_name_short_passthrough() {
        let mut map = HashMap::new();
        let result = map_tool_name("short_name", &mut map);
        assert_eq!(result, "short_name");
        assert!(map.is_empty(), "短名称不应产生映射");
    }

    #[test]
    fn test_map_tool_name_long_creates_mapping() {
        let mut map = HashMap::new();
        let long_name = "mcp__plugin_very_long_server_name__extremely_long_tool_name_exceeds_63";
        let result = map_tool_name(long_name, &mut map);
        assert!(result.len() <= TOOL_NAME_MAX_LEN);
        assert_eq!(map.get(&result), Some(&long_name.to_string()));
    }

    #[test]
    fn test_tool_name_mapping_in_convert_request() {
        use super::super::types::{Message as AnthropicMessage, Tool as AnthropicTool};

        let long_tool_name =
            "mcp__plugin_very_long_server_name__extremely_long_tool_name_exceeds_63";
        assert!(long_tool_name.len() > TOOL_NAME_MAX_LEN);

        let mut schema = std::collections::HashMap::new();
        schema.insert("type".to_string(), serde_json::json!("object"));
        schema.insert("properties".to_string(), serde_json::json!({}));

        let req = MessagesRequest {
            model: "claude-sonnet-4-5-20250929".to_string(),
            max_tokens: 1024,
            messages: vec![AnthropicMessage {
                role: "user".to_string(),
                content: serde_json::json!("test"),
            }],
            system: None,
            stream: false,
            tools: Some(vec![AnthropicTool {
                name: long_tool_name.to_string(),
                description: "A test tool".to_string(),
                input_schema: schema,
                tool_type: None,
                max_uses: None,
                cache_control: None,
            }]),
            thinking: None,
            tool_choice: None,
            output_config: None,
            metadata: None,
        };

        let result = convert_request(&req).unwrap();

        // 应该有映射
        assert_eq!(result.tool_name_map.len(), 1);

        // 映射中的值应该是原始名称
        let (short, original) = result.tool_name_map.iter().next().unwrap();
        assert_eq!(original, long_tool_name);
        assert!(short.len() <= TOOL_NAME_MAX_LEN);

        // Kiro 请求中的工具名应该是短名称
        let tools = &result
            .conversation_state
            .current_message
            .user_input_message
            .user_input_message_context
            .tools;
        assert_eq!(tools[0].tool_specification.name, *short);
    }

    #[test]
    fn test_tool_name_mapping_in_history() {
        use super::super::types::{Message as AnthropicMessage, Tool as AnthropicTool};

        let long_tool_name =
            "mcp__plugin_very_long_server_name__extremely_long_tool_name_exceeds_63";

        let mut schema = std::collections::HashMap::new();
        schema.insert("type".to_string(), serde_json::json!("object"));
        schema.insert("properties".to_string(), serde_json::json!({}));

        let req = MessagesRequest {
            model: "claude-sonnet-4-5-20250929".to_string(),
            max_tokens: 1024,
            messages: vec![
                AnthropicMessage {
                    role: "user".to_string(),
                    content: serde_json::json!("use the tool"),
                },
                AnthropicMessage {
                    role: "assistant".to_string(),
                    content: serde_json::json!([
                        {"type": "text", "text": "calling tool"},
                        {"type": "tool_use", "id": "toolu_01", "name": long_tool_name, "input": {}}
                    ]),
                },
                AnthropicMessage {
                    role: "user".to_string(),
                    content: serde_json::json!([
                        {"type": "tool_result", "tool_use_id": "toolu_01", "content": "done"}
                    ]),
                },
            ],
            system: None,
            stream: false,
            tools: Some(vec![AnthropicTool {
                name: long_tool_name.to_string(),
                description: "A test tool".to_string(),
                input_schema: schema,
                tool_type: None,
                max_uses: None,
                cache_control: None,
            }]),
            thinking: None,
            tool_choice: None,
            output_config: None,
            metadata: None,
        };

        let result = convert_request(&req).unwrap();
        let short_name = result.tool_name_map.iter().next().unwrap().0.clone();

        // 历史中 assistant 消息的 tool_use name 也应该被映射
        let history = &result.conversation_state.history;
        let mut found = false;
        for msg in history {
            if let Message::Assistant(a) = msg
                && let Some(ref tool_uses) = a.assistant_response_message.tool_uses
            {
                for tu in tool_uses {
                    if tu.tool_use_id == "toolu_01" {
                        assert_eq!(tu.name, short_name, "历史中的 tool_use name 应该是短名称");
                        found = true;
                    }
                }
            }
        }
        assert!(found, "应该在历史中找到 tool_use");
    }

    #[test]
    fn test_history_tools_added_to_tools_list() {
        use super::super::types::Message as AnthropicMessage;

        // 创建一个请求，历史中有工具使用，但 tools 列表为空
        let req = MessagesRequest {
            model: "claude-sonnet-4-5-20250929".to_string(),
            max_tokens: 1024,
            messages: vec![
                AnthropicMessage {
                    role: "user".to_string(),
                    content: serde_json::json!("Read the file"),
                },
                AnthropicMessage {
                    role: "assistant".to_string(),
                    content: serde_json::json!([
                        {"type": "text", "text": "I'll read the file."},
                        {"type": "tool_use", "id": "tool-1", "name": "read", "input": {"path": "/test.txt"}}
                    ]),
                },
                AnthropicMessage {
                    role: "user".to_string(),
                    content: serde_json::json!([
                        {"type": "tool_result", "tool_use_id": "tool-1", "content": "file content"}
                    ]),
                },
            ],
            stream: false,
            system: None,
            tools: None, // 没有提供工具定义
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
        };

        let result = convert_request(&req).unwrap();

        // 验证 tools 列表中包含了历史中使用的工具的占位符定义
        let tools = &result
            .conversation_state
            .current_message
            .user_input_message
            .user_input_message_context
            .tools;

        assert!(!tools.is_empty(), "tools 列表不应为空");
        assert!(
            tools.iter().any(|t| t.tool_specification.name == "read"),
            "tools 列表应包含 'read' 工具的占位符定义"
        );
    }

    #[test]
    fn test_extract_session_id_valid() {
        // 测试有效的 user_id 格式
        let user_id = "user_0dede55c6dcc4a11a30bbb5e7f22e6fdf86cdeba3820019cc27612af4e1243cd_account__session_8bb5523b-ec7c-4540-a9ca-beb6d79f1552";
        let session_id = extract_session_id(user_id);
        assert_eq!(
            session_id,
            Some("8bb5523b-ec7c-4540-a9ca-beb6d79f1552".to_string())
        );
    }

    #[test]
    fn test_extract_session_id_json_format() {
        // 测试 JSON 格式的 user_id
        let user_id = r#"{"device_id":"0dede55c6dcc4a11a30bbb5e7f22e6fdf86cdeba3820019cc27612af4e1243cd","account_uuid":"","session_id":"8bb5523b-ec7c-4540-a9ca-beb6d79f1552"}"#;
        let session_id = extract_session_id(user_id);
        assert_eq!(
            session_id,
            Some("8bb5523b-ec7c-4540-a9ca-beb6d79f1552".to_string())
        );
    }

    #[test]
    fn test_extract_session_id_json_invalid_session() {
        // 测试 JSON 格式但 session_id 不是有效 UUID
        let user_id = r#"{"device_id":"abc","session_id":"not-a-uuid"}"#;
        let session_id = extract_session_id(user_id);
        assert_eq!(session_id, None);
    }

    #[test]
    fn test_extract_session_id_no_session() {
        // 测试没有 session 的 user_id
        let user_id = "user_0dede55c6dcc4a11a30bbb5e7f22e6fdf86cdeba3820019cc27612af4e1243cd";
        let session_id = extract_session_id(user_id);
        assert_eq!(session_id, None);
    }

    #[test]
    fn test_extract_session_id_invalid_uuid() {
        // 测试无效的 UUID 格式
        let user_id = "user_xxx_session_invalid-uuid";
        let session_id = extract_session_id(user_id);
        assert_eq!(session_id, None);
    }

    #[test]
    fn test_convert_request_with_session_metadata() {
        use super::super::types::{Message as AnthropicMessage, Metadata};

        // 测试带有 metadata 的请求，应该使用 session UUID 作为 conversationId
        let req = MessagesRequest {
            model: "claude-sonnet-4-5-20250929".to_string(),
            max_tokens: 1024,
            messages: vec![AnthropicMessage {
                role: "user".to_string(),
                content: serde_json::json!("Hello"),
            }],
            stream: false,
            system: None,
            tools: None,
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: Some(Metadata {
                user_id: Some(
                    "user_0dede55c6dcc4a11a30bbb5e7f22e6fdf86cdeba3820019cc27612af4e1243cd_account__session_a0662283-7fd3-4399-a7eb-52b9a717ae88".to_string(),
                ),
            }),
        };

        let result = convert_request(&req).unwrap();
        assert_eq!(
            result.conversation_state.conversation_id,
            "a0662283-7fd3-4399-a7eb-52b9a717ae88"
        );
    }

    #[test]
    fn test_convert_request_without_metadata() {
        use super::super::types::Message as AnthropicMessage;

        // 测试没有 metadata 的请求，应该生成新的 UUID
        let req = MessagesRequest {
            model: "claude-sonnet-4-5-20250929".to_string(),
            max_tokens: 1024,
            messages: vec![AnthropicMessage {
                role: "user".to_string(),
                content: serde_json::json!("Hello"),
            }],
            stream: false,
            system: None,
            tools: None,
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
        };

        let result = convert_request(&req).unwrap();
        // 验证生成的是有效的 UUID 格式
        assert_eq!(result.conversation_state.conversation_id.len(), 36);
        assert_eq!(
            result
                .conversation_state
                .conversation_id
                .chars()
                .filter(|c| *c == '-')
                .count(),
            4
        );
    }

    #[test]
    fn test_validate_tool_pairing_orphaned_result() {
        // 测试孤立的 tool_result 被过滤
        // 历史中没有 tool_use，但 tool_results 中有 tool_result
        let history = vec![
            Message::User(HistoryUserMessage::new("Hello", "claude-sonnet-4.5")),
            Message::Assistant(HistoryAssistantMessage::new("Hi there!")),
        ];

        let tool_results = vec![ToolResult::success("orphan-123", "some result")];

        let (filtered, _) = validate_tool_pairing(&history, &tool_results);

        // 孤立的 tool_result 应该被过滤掉
        assert!(filtered.is_empty(), "孤立的 tool_result 应该被过滤");
    }

    #[test]
    fn test_validate_tool_pairing_orphaned_use() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 测试孤立的 tool_use（有 tool_use 但没有对应的 tool_result）
        let mut assistant_msg = AssistantMessage::new("I'll read the file.");
        assistant_msg = assistant_msg.with_tool_uses(vec![
            ToolUseEntry::new("tool-orphan", "read")
                .with_input(serde_json::json!({"path": "/test.txt"})),
        ]);

        let history = vec![
            Message::User(HistoryUserMessage::new(
                "Read the file",
                "claude-sonnet-4.5",
            )),
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg,
            }),
        ];

        // 没有 tool_result
        let tool_results: Vec<ToolResult> = vec![];

        let (filtered, orphaned) = validate_tool_pairing(&history, &tool_results);

        // 结果应该为空（因为没有 tool_result）
        // 同时应该返回孤立的 tool_use_id
        assert!(filtered.is_empty());
        assert!(orphaned.contains("tool-orphan"));
    }

    #[test]
    fn test_validate_tool_pairing_valid() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 测试正常配对的情况
        let mut assistant_msg = AssistantMessage::new("I'll read the file.");
        assistant_msg = assistant_msg.with_tool_uses(vec![
            ToolUseEntry::new("tool-1", "read")
                .with_input(serde_json::json!({"path": "/test.txt"})),
        ]);

        let history = vec![
            Message::User(HistoryUserMessage::new(
                "Read the file",
                "claude-sonnet-4.5",
            )),
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg,
            }),
        ];

        let tool_results = vec![ToolResult::success("tool-1", "file content")];

        let (filtered, orphaned) = validate_tool_pairing(&history, &tool_results);

        // 配对成功，应该保留，无孤立
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].tool_use_id, "tool-1");
        assert!(orphaned.is_empty());
    }

    #[test]
    fn test_validate_tool_pairing_mixed() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 测试混合情况：部分配对成功，部分孤立
        let mut assistant_msg = AssistantMessage::new("I'll use two tools.");
        assistant_msg = assistant_msg.with_tool_uses(vec![
            ToolUseEntry::new("tool-1", "read").with_input(serde_json::json!({})),
            ToolUseEntry::new("tool-2", "write").with_input(serde_json::json!({})),
        ]);

        let history = vec![
            Message::User(HistoryUserMessage::new("Do something", "claude-sonnet-4.5")),
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg,
            }),
        ];

        // tool_results: tool-1 配对，tool-3 孤立
        let tool_results = vec![
            ToolResult::success("tool-1", "result 1"),
            ToolResult::success("tool-3", "orphan result"), // 孤立
        ];

        let (filtered, orphaned) = validate_tool_pairing(&history, &tool_results);

        // 只有 tool-1 应该保留
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].tool_use_id, "tool-1");
        // tool-2 是孤立的 tool_use（无 result），tool-3 是孤立的 tool_result
        assert!(orphaned.contains("tool-2"));
    }

    #[test]
    fn test_validate_tool_pairing_history_already_paired() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 测试历史中已配对的 tool_use 不应该被报告为孤立
        // 场景：多轮对话中，之前的 tool_use 已经在历史中有对应的 tool_result
        let mut assistant_msg1 = AssistantMessage::new("I'll read the file.");
        assistant_msg1 = assistant_msg1.with_tool_uses(vec![
            ToolUseEntry::new("tool-1", "read")
                .with_input(serde_json::json!({"path": "/test.txt"})),
        ]);

        // 构建历史中的 user 消息，包含 tool_result
        let mut user_msg_with_result = UserMessage::new("", "claude-sonnet-4.5");
        let mut ctx = UserInputMessageContext::new();
        ctx = ctx.with_tool_results(vec![ToolResult::success("tool-1", "file content")]);
        user_msg_with_result = user_msg_with_result.with_context(ctx);

        let history = vec![
            // 第一轮：用户请求
            Message::User(HistoryUserMessage::new(
                "Read the file",
                "claude-sonnet-4.5",
            )),
            // 第一轮：assistant 使用工具
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg1,
            }),
            // 第二轮：用户返回工具结果（历史中已配对）
            Message::User(HistoryUserMessage {
                user_input_message: user_msg_with_result,
            }),
            // 第二轮：assistant 响应
            Message::Assistant(HistoryAssistantMessage::new("The file contains...")),
        ];

        // 当前消息没有 tool_results（用户只是继续对话）
        let tool_results: Vec<ToolResult> = vec![];

        let (filtered, orphaned) = validate_tool_pairing(&history, &tool_results);

        // 结果应该为空，且不应该有孤立 tool_use
        // 因为 tool-1 已经在历史中配对了
        assert!(filtered.is_empty());
        assert!(orphaned.is_empty());
    }

    #[test]
    fn test_validate_tool_pairing_duplicate_result() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 测试重复的 tool_result（历史中已配对，当前消息又发送了相同的 tool_result）
        let mut assistant_msg = AssistantMessage::new("I'll read the file.");
        assistant_msg = assistant_msg.with_tool_uses(vec![
            ToolUseEntry::new("tool-1", "read")
                .with_input(serde_json::json!({"path": "/test.txt"})),
        ]);

        // 历史中已有 tool_result
        let mut user_msg_with_result = UserMessage::new("", "claude-sonnet-4.5");
        let mut ctx = UserInputMessageContext::new();
        ctx = ctx.with_tool_results(vec![ToolResult::success("tool-1", "file content")]);
        user_msg_with_result = user_msg_with_result.with_context(ctx);

        let history = vec![
            Message::User(HistoryUserMessage::new(
                "Read the file",
                "claude-sonnet-4.5",
            )),
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg,
            }),
            Message::User(HistoryUserMessage {
                user_input_message: user_msg_with_result,
            }),
            Message::Assistant(HistoryAssistantMessage::new("Done")),
        ];

        // 当前消息又发送了相同的 tool_result（重复）
        let tool_results = vec![ToolResult::success("tool-1", "file content again")];

        let (filtered, _) = validate_tool_pairing(&history, &tool_results);

        // 重复的 tool_result 应该被过滤掉
        assert!(filtered.is_empty(), "重复的 tool_result 应该被过滤");
    }

    #[test]
    fn test_convert_assistant_message_tool_use_only() {
        use super::super::types::Message as AnthropicMessage;

        // 测试仅包含 tool_use 的 assistant 消息（无 text 块）
        // Kiro API 要求 content 字段不能为空
        let msg = AnthropicMessage {
            role: "assistant".to_string(),
            content: serde_json::json!([
                {"type": "tool_use", "id": "toolu_01ABC", "name": "read_file", "input": {"path": "/test.txt"}}
            ]),
        };

        let result =
            convert_assistant_message(&msg, &mut HashMap::new(), true).expect("应该成功转换");

        // 验证 content 不为空（使用占位符）
        assert!(
            !result.assistant_response_message.content.is_empty(),
            "content 不应为空"
        );
        assert_eq!(
            result.assistant_response_message.content, " ",
            "仅 tool_use 时应使用 ' ' 占位符"
        );

        // 验证 tool_uses 被正确保留
        let tool_uses = result
            .assistant_response_message
            .tool_uses
            .expect("应该有 tool_uses");
        assert_eq!(tool_uses.len(), 1);
        assert_eq!(tool_uses[0].tool_use_id, "toolu_01ABC");
        assert_eq!(tool_uses[0].name, "read_file");
    }

    #[test]
    fn test_convert_assistant_message_with_text_and_tool_use() {
        use super::super::types::Message as AnthropicMessage;

        // 测试同时包含 text 和 tool_use 的 assistant 消息
        let msg = AnthropicMessage {
            role: "assistant".to_string(),
            content: serde_json::json!([
                {"type": "text", "text": "Let me read that file for you."},
                {"type": "tool_use", "id": "toolu_02XYZ", "name": "read_file", "input": {"path": "/data.json"}}
            ]),
        };

        let result =
            convert_assistant_message(&msg, &mut HashMap::new(), true).expect("应该成功转换");

        // 验证 content 使用原始文本（不是占位符）
        assert_eq!(
            result.assistant_response_message.content,
            "Let me read that file for you."
        );

        // 验证 tool_uses 被正确保留
        let tool_uses = result
            .assistant_response_message
            .tool_uses
            .expect("应该有 tool_uses");
        assert_eq!(tool_uses.len(), 1);
        assert_eq!(tool_uses[0].tool_use_id, "toolu_02XYZ");
    }

    #[test]
    fn test_remove_orphaned_tool_uses() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 测试从历史中移除孤立的 tool_use
        let mut assistant_msg = AssistantMessage::new("I'll use multiple tools.");
        assistant_msg = assistant_msg.with_tool_uses(vec![
            ToolUseEntry::new("tool-1", "read").with_input(serde_json::json!({})),
            ToolUseEntry::new("tool-2", "write").with_input(serde_json::json!({})),
            ToolUseEntry::new("tool-3", "delete").with_input(serde_json::json!({})),
        ]);

        let mut history = vec![
            Message::User(HistoryUserMessage::new("Do something", "claude-sonnet-4.5")),
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg,
            }),
        ];

        // 移除 tool-1 和 tool-3
        let mut orphaned = std::collections::HashSet::new();
        orphaned.insert("tool-1".to_string());
        orphaned.insert("tool-3".to_string());

        remove_orphaned_tool_uses(&mut history, &orphaned);

        // 验证只剩下 tool-2
        if let Message::Assistant(ref assistant_msg) = history[1] {
            let tool_uses = assistant_msg
                .assistant_response_message
                .tool_uses
                .as_ref()
                .expect("应该还有 tool_uses");
            assert_eq!(tool_uses.len(), 1);
            assert_eq!(tool_uses[0].tool_use_id, "tool-2");
        } else {
            panic!("应该是 Assistant 消息");
        }
    }

    #[test]
    fn test_remove_orphaned_tool_uses_all_removed() {
        use crate::kiro::model::requests::tool::ToolUseEntry;

        // 测试移除所有 tool_use 后，tool_uses 变为 None
        let mut assistant_msg = AssistantMessage::new("I'll use a tool.");
        assistant_msg = assistant_msg.with_tool_uses(vec![
            ToolUseEntry::new("tool-1", "read").with_input(serde_json::json!({})),
        ]);

        let mut history = vec![
            Message::User(HistoryUserMessage::new("Do something", "claude-sonnet-4.5")),
            Message::Assistant(HistoryAssistantMessage {
                assistant_response_message: assistant_msg,
            }),
        ];

        let mut orphaned = std::collections::HashSet::new();
        orphaned.insert("tool-1".to_string());

        remove_orphaned_tool_uses(&mut history, &orphaned);

        // 验证 tool_uses 变为 None
        if let Message::Assistant(ref assistant_msg) = history[1] {
            assert!(
                assistant_msg.assistant_response_message.tool_uses.is_none(),
                "移除所有 tool_use 后应为 None"
            );
        } else {
            panic!("应该是 Assistant 消息");
        }
    }

    #[test]
    fn test_merge_consecutive_assistant_messages() {
        // 测试连续 assistant 消息被正确合并（Issue #79）
        use super::super::types::Message as AnthropicMessage;

        let msg1 = AnthropicMessage {
            role: "assistant".to_string(),
            content: serde_json::json!([
                {"type": "thinking", "thinking": "Let me think about this..."},
                {"type": "text", "text": " "}
            ]),
        };

        let msg2 = AnthropicMessage {
            role: "assistant".to_string(),
            content: serde_json::json!([
                {"type": "thinking", "thinking": "I should read the file."},
                {"type": "text", "text": "Let me read that file."},
                {"type": "tool_use", "id": "toolu_01ABC", "name": "read_file", "input": {"path": "/test.txt"}}
            ]),
        };

        let messages: Vec<&AnthropicMessage> = vec![&msg1, &msg2];
        let result =
            merge_assistant_messages(&messages, &mut HashMap::new(), true).expect("合并应成功");

        let content = &result.assistant_response_message.content;
        assert!(
            !content.contains("<thinking>"),
            "reasoning must not be answer text"
        );
        assert!(
            result
                .assistant_response_message
                .reasoning_content
                .is_none(),
            "unsigned or multiple thinking blocks are not replayed"
        );
        assert!(
            !content.contains("Let me think about this"),
            "thinking text must stay out of content"
        );
        assert!(
            content.contains("Let me read that file"),
            "应包含第二条消息的 text 内容"
        );

        let tool_uses = result
            .assistant_response_message
            .tool_uses
            .expect("应有 tool_uses");
        assert_eq!(tool_uses.len(), 1);
        assert_eq!(tool_uses[0].tool_use_id, "toolu_01ABC");
    }

    #[test]
    fn test_consecutive_assistant_with_tool_use_result_pairing() {
        // 测试 Issue #79 的完整场景
        use super::super::types::Message as AnthropicMessage;

        let req = MessagesRequest {
            model: "claude-sonnet-4-5-20250929".to_string(),
            max_tokens: 1024,
            messages: vec![
                AnthropicMessage {
                    role: "user".to_string(),
                    content: serde_json::json!("Read the config file"),
                },
                AnthropicMessage {
                    role: "assistant".to_string(),
                    content: serde_json::json!([
                        {"type": "thinking", "thinking": "I need to read the file..."},
                        {"type": "text", "text": " "}
                    ]),
                },
                AnthropicMessage {
                    role: "assistant".to_string(),
                    content: serde_json::json!([
                        {"type": "thinking", "thinking": "Let me read the config."},
                        {"type": "text", "text": "I'll read the config file for you."},
                        {"type": "tool_use", "id": "toolu_01XYZ", "name": "read_file", "input": {"path": "/config.json"}}
                    ]),
                },
                AnthropicMessage {
                    role: "user".to_string(),
                    content: serde_json::json!([
                        {"type": "tool_result", "tool_use_id": "toolu_01XYZ", "content": "{\"key\": \"value\"}"}
                    ]),
                },
            ],
            stream: false,
            system: None,
            tools: None,
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
        };

        let result = convert_request(&req);
        assert!(
            result.is_ok(),
            "连续 assistant 消息场景不应报错: {:?}",
            result.err()
        );

        let state = result.unwrap().conversation_state;
        let mut found_tool_use = false;
        for msg in &state.history {
            if let Message::Assistant(assistant_msg) = msg
                && let Some(ref tool_uses) = assistant_msg.assistant_response_message.tool_uses
                && tool_uses.iter().any(|t| t.tool_use_id == "toolu_01XYZ")
            {
                found_tool_use = true;
                break;
            }
        }
        assert!(found_tool_use, "合并后的 assistant 消息应包含 tool_use");
    }
}

#[cfg(test)]
mod native_history_reasoning_tests {
    use super::*;
    use serde_json::json;

    fn message(blocks: serde_json::Value) -> super::super::types::Message {
        super::super::types::Message {
            role: "assistant".into(),
            content: blocks,
        }
    }

    fn convert(messages: &[&super::super::types::Message]) -> AssistantMessage {
        merge_assistant_messages(messages, &mut HashMap::new(), true)
            .unwrap()
            .assistant_response_message
    }

    #[test]
    fn signed_reasoning_is_separate_and_preserved_exactly() {
        let m = message(json!([
            {"type":"thinking","thinking":"  private plan\n", "signature":" sig \n"},
            {"type":"text","text":"answer"}
        ]));
        let wire = serde_json::to_value(convert(&[&m])).unwrap();
        assert_eq!(wire["content"], "answer");
        assert!(!wire["content"].as_str().unwrap().contains("<thinking>"));
        assert!(!wire["content"].as_str().unwrap().contains("private plan"));
        assert_eq!(
            wire["reasoningContent"],
            json!({"reasoningText":{
                "text":"  private plan\n", "signature":" sig \n"
            }})
        );
    }

    #[test]
    fn redacted_reasoning_roundtrips_without_double_encoding() {
        let m = message(json!([{"type":"redacted_thinking","data":"c2VjcmV0"}]));
        let wire = serde_json::to_value(convert(&[&m])).unwrap();
        assert_eq!(wire["content"], " ");
        assert_eq!(
            wire["reasoningContent"],
            json!({"redactedContent":"c2VjcmV0"})
        );
        let roundtrip: AssistantMessage = serde_json::from_value(wire).unwrap();
        assert_eq!(
            roundtrip.reasoning_content,
            Some(KiroReasoningContent::RedactedContent("c2VjcmV0".into()))
        );
    }

    #[test]
    fn unsigned_placeholder_empty_or_invalid_redacted_is_not_replayed() {
        for block in [
            json!({"type":"thinking","thinking":"secret"}),
            json!({"type":"thinking","thinking":"secret","signature":"   "}),
            json!({"type":"thinking","thinking":"secret","signature":super::super::stream::THINKING_SIGNATURE_PLACEHOLDER}),
            json!({"type":"thinking","thinking":"","signature":"sig"}),
            json!({"type":"redacted_thinking","data":"invalid!"}),
            json!({"type":"redacted_thinking","data":""}),
        ] {
            let m = message(json!([block]));
            let a = convert(&[&m]);
            assert!(a.reasoning_content.is_none());
            assert_eq!(a.content, " ");
            assert!(!a.content.contains("<thinking>"));
            assert!(!a.content.contains("secret"));
        }
    }

    #[test]
    fn multiple_blocks_never_replay_a_partial_signed_subset() {
        let signed = json!({"type":"thinking","thinking":"signed","signature":"sig"});
        let unsigned = json!({"type":"thinking","thinking":"unsigned"});
        let redacted = json!({"type":"redacted_thinking","data":"c2VjcmV0"});
        for blocks in [
            json!([unsigned.clone(), signed.clone()]),
            json!([signed.clone(), unsigned.clone()]),
            json!([signed.clone(), signed.clone()]),
            json!([signed.clone(), redacted]),
        ] {
            let m = message(blocks);
            let a = convert(&[&m]);
            assert!(a.reasoning_content.is_none());
            assert_eq!(a.content, " ");
            assert!(!a.content.contains("<thinking>"));
        }
        let a = message(json!([unsigned]));
        let b = message(json!([signed]));
        for messages in [&[&a, &b][..], &[&b, &a][..]] {
            let m = convert(messages);
            assert_eq!(m.content, " ");
            assert!(m.reasoning_content.is_none());
        }
    }

    #[test]
    fn interleaved_visible_text_stays_clean_when_reasoning_is_omitted() {
        let m = message(json!([
            {"type":"thinking","thinking":"T1","signature":"sig-1"},
            {"type":"text","text":"X"},
            {"type":"thinking","thinking":"T2","signature":"sig-2"},
            {"type":"text","text":"Y"}
        ]));
        let a = convert(&[&m]);
        assert_eq!(a.content, "X\n\nY");
        assert!(a.reasoning_content.is_none());
        assert!(!a.content.contains("<thinking>"));
        assert!(!a.content.contains("T1") && !a.content.contains("T2"));
    }

    #[test]
    fn one_signed_block_survives_merge_with_text_and_tool_use() {
        let a = message(json!([{"type":"thinking","thinking":"plan","signature":"sig"}]));
        let b = message(json!([
            {"type":"text","text":"answer"},
            {"type":"tool_use","id":"t1","name":"read","input":{}}
        ]));
        let result = convert(&[&a, &b]);
        assert_eq!(result.content, "answer");
        assert!(!result.content.contains("<thinking>"));
        assert!(!result.content.contains("plan"));
        assert!(result.reasoning_content.is_some());
        assert_eq!(result.tool_uses.unwrap()[0].tool_use_id, "t1");
    }

    #[test]
    fn native_history_does_not_mutate_request_or_wrap_thinking_tags() {
        let raw = json!({
            "model":"claude-opus-5.5",
            "max_tokens":1024,
            "stream":false,
            "tools":null,
            "tool_choice":null,
            "metadata":null,
            "thinking":{"type":"adaptive"},
            "output_config":{"effort":"high"},
            "messages":[
                {"role":"user","content":"hello"},
                {"role":"assistant","content":[
                    {"type":"thinking","thinking":"plan","signature":"sig","cache_control":{"type":"ephemeral"}},
                    {"type":"text","text":"answer"}
                ]},
                {"role":"user","content":"continue"}
            ]
        });
        let req: MessagesRequest = serde_json::from_value(raw).unwrap();
        let before = format!("{req:?}");
        let result = convert_request(&req).unwrap();
        assert_eq!(format!("{req:?}"), before);
        let wire = serde_json::to_string(&result.conversation_state).unwrap();
        assert!(wire.contains("reasoningContent"));
        assert!(wire.contains("\"text\":\"plan\""));
        assert!(wire.contains("\"signature\":\"sig\""));
        assert!(wire.contains("\"content\":\"answer\""));
        assert!(!wire.contains("<thinking>"));
        assert!(!wire.contains("<thinking_mode>"));
        assert!(!wire.contains("<thinking_effort>"));
        assert_eq!(
            result
                .additional_model_request_fields
                .as_ref()
                .and_then(|f| f.output_config.as_ref())
                .map(|c| c.effort.as_str()),
            Some("high")
        );
        assert!(
            result
                .additional_model_request_fields
                .as_ref()
                .unwrap()
                .reasoning
                .is_none()
        );
        let body = serde_json::to_value(crate::kiro::model::requests::kiro::KiroRequest {
            conversation_state: result.conversation_state,
            profile_arn: None,
            additional_model_request_fields: result.additional_model_request_fields,
        })
        .unwrap();
        assert_eq!(
            body["additionalModelRequestFields"]["output_config"]["effort"],
            "high"
        );
        assert!(body.get("additional_model_request_fields").is_none());
        let rendered = body.to_string();
        assert!(!rendered.contains("<thinking_mode>"));
        assert!(!rendered.contains("<thinking_effort>"));
        assert!(!rendered.contains("<max_thinking_length>"));
    }

    fn request(value: serde_json::Value) -> MessagesRequest {
        serde_json::from_value(value).unwrap()
    }

    fn base_messages() -> serde_json::Value {
        json!([
            {"role":"user","content":"hello"},
            {"role":"user","content":"continue"}
        ])
    }

    #[test]
    fn native_models_send_effort_without_thinking_prefix() {
        for (model, thinking, effort) in [
            ("claude-opus-5.5", json!({"type":"adaptive"}), "high"),
            (
                "claude-opus-5.5",
                json!({"type":"enabled","budget_tokens":2048}),
                "low",
            ),
            ("claude-opus-4.7", json!({"type":"adaptive"}), "xhigh"),
            (
                "claude-sonnet-4.6",
                json!({"type":"enabled","budget_tokens":20000}),
                "high",
            ),
            ("claude-sonnet-5", json!({"type":"adaptive"}), "medium"),
        ] {
            let mut body = json!({
                "model": model,
                "max_tokens": 1024,
                "stream": false,
                "tools": null,
                "tool_choice": null,
                "metadata": null,
                "thinking": thinking,
                "output_config": {"effort": effort},
                "messages": base_messages(),
            });
            if effort == "low" {
                // enabled + budget is the effort source when the client sends no effort
                body["output_config"] = json!(null);
            }
            let result = convert_request(&request(body)).unwrap();
            let wire = serde_json::to_string(&result.conversation_state).unwrap();
            assert!(
                !wire.contains("<thinking_mode>") && !wire.contains("<thinking_effort>"),
                "{model} must not keep prompt tags: {wire}"
            );
            assert!(
                !result
                    .conversation_state
                    .current_message
                    .user_input_message
                    .content
                    .contains("<thinking_"),
                "{model} current message leaked a thinking prefix"
            );
            let got = result
                .additional_model_request_fields
                .as_ref()
                .and_then(|f| f.output_config.as_ref())
                .map(|c| c.effort.clone());
            let expected = if effort == "low" { "low" } else { effort };
            assert_eq!(got.as_deref(), Some(expected), "{model}");
        }
    }

    #[test]
    fn opus_46_enabled_keeps_legacy_prefix_and_adaptive_uses_native_effort() {
        let enabled = request(json!({
            "model":"claude-opus-4.6",
            "max_tokens":1024,
            "stream":false,
            "tools":null,
            "tool_choice":null,
            "metadata":null,
            "thinking":{"type":"enabled","budget_tokens":2048},
            "messages":[{"role":"user","content":"hello"}]
        }));
        assert!(build_additional_model_request_fields(&enabled, "claude-opus-4.6").is_none());
        let prefix = generate_thinking_prefix(&enabled, "claude-opus-4.6")
            .expect("enabled mode must retain its legacy thinking controls");
        assert!(prefix.contains("<thinking_mode>adaptive</thinking_mode>"));
        assert!(prefix.contains("<thinking_effort>"));
        let enabled_result = convert_request(&enabled).unwrap();
        assert!(enabled_result.additional_model_request_fields.is_none());
        assert!(
            serde_json::to_string(&enabled_result.conversation_state)
                .unwrap()
                .contains(&prefix)
        );

        let adaptive = request(json!({
            "model":"claude-opus-4.6",
            "max_tokens":1024,
            "stream":false,
            "tools":null,
            "tool_choice":null,
            "metadata":null,
            "thinking":{"type":"adaptive"},
            "output_config":{"effort":"high"},
            "messages":[{"role":"user","content":"hello"}]
        }));
        let adaptive_result = convert_request(&adaptive).unwrap();
        assert_eq!(
            adaptive_result
                .additional_model_request_fields
                .unwrap()
                .output_config
                .unwrap()
                .effort,
            "high"
        );
        let wire = serde_json::to_string(&adaptive_result.conversation_state).unwrap();
        assert!(!wire.contains("<thinking_mode>") && !wire.contains("<thinking_effort>"));
    }

    #[test]
    fn legacy_enabled_models_keep_budget_prefix() {
        let req = request(json!({
            "model":"claude-sonnet-4.5",
            "max_tokens":1024,
            "stream":false,
            "tools":null,
            "tool_choice":null,
            "metadata":null,
            "thinking":{"type":"enabled","budget_tokens":2048},
            "messages":[{"role":"user","content":"hello"}]
        }));
        assert!(build_additional_model_request_fields(&req, "claude-sonnet-4.5").is_none());
        assert_eq!(
            generate_thinking_prefix(&req, "claude-sonnet-4.5").as_deref(),
            Some(
                "<thinking_mode>enabled</thinking_mode><max_thinking_length>2048</max_thinking_length>"
            )
        );
        let result = convert_request(&req).unwrap();
        assert!(result.additional_model_request_fields.is_none());
        assert!(
            serde_json::to_string(&result.conversation_state)
                .unwrap()
                .contains("<max_thinking_length>2048</max_thinking_length>")
        );
    }

    #[test]
    fn effort_normalization_and_budget_tiers() {
        assert_eq!(effort_from_budget_tokens(2_000), "low");
        assert_eq!(effort_from_budget_tokens(4_000), "low");
        assert_eq!(effort_from_budget_tokens(10_000), "medium");
        assert_eq!(effort_from_budget_tokens(16_000), "medium");
        assert_eq!(effort_from_budget_tokens(20_000), "high");
        assert_eq!(effort_from_budget_tokens(64_000), "high");
        assert_eq!(effort_from_budget_tokens(100_000), "xhigh");

        let xhigh = request(json!({
            "model":"claude-opus-4.6",
            "max_tokens":16,
            "tools":null,
            "tool_choice":null,
            "metadata":null,
            "thinking":{"type":"adaptive"},
            "output_config":{"effort":"xhigh"},
            "messages":[{"role":"user","content":"hi"}]
        }));
        assert_eq!(
            build_additional_model_request_fields(&xhigh, "claude-opus-4.6")
                .unwrap()
                .output_config
                .unwrap()
                .effort,
            "high"
        );
        let kept = request(json!({
            "model":"claude-opus-5.5",
            "max_tokens":16,
            "tools":null,
            "tool_choice":null,
            "metadata":null,
            "thinking":{"type":"adaptive"},
            "output_config":{"effort":"xhigh"},
            "messages":[{"role":"user","content":"hi"}]
        }));
        assert_eq!(
            build_additional_model_request_fields(&kept, "claude-opus-5.5")
                .unwrap()
                .output_config
                .unwrap()
                .effort,
            "xhigh"
        );
    }

    #[test]
    fn model_keeps_prior_thinking_matches_official_families() {
        for model in [
            "claude-opus-4.5",
            "claude-opus-5.5",
            "claude-sonnet-4.6",
            "claude-haiku-5",
            "claude-fable-5.1",
            "claude-5",
        ] {
            assert!(model_keeps_prior_thinking(model), "{model}");
        }
        for model in [
            "claude-sonnet-4.5",
            "claude-opus-4",
            "claude-haiku-4.5",
            "gpt-4",
        ] {
            assert!(!model_keeps_prior_thinking(model), "{model}");
        }
    }

    #[test]
    fn finished_turn_reasoning_follows_model_policy_and_current_loop_is_kept() {
        let prior = json!({
            "max_tokens": 1024,
            "stream": false,
            "tools": null,
            "tool_choice": null,
            "metadata": null,
            "messages": [
                {"role":"user","content":"hello"},
                {"role":"assistant","content":[
                    {"type":"thinking","thinking":"PRIOR_PLAN","signature":"sig"},
                    {"type":"text","text":"answer"}
                ]},
                {"role":"user","content":"continue"}
            ]
        });
        let mut opus = prior.clone();
        opus["model"] = json!("claude-opus-5.5");
        opus["thinking"] = json!({"type":"adaptive"});
        opus["output_config"] = json!({"effort":"high"});
        let opus_result = convert_request(&request(opus)).unwrap();
        let opus_wire = serde_json::to_string(&opus_result.conversation_state).unwrap();
        assert!(opus_wire.contains("PRIOR_PLAN"));
        assert!(opus_wire.contains("reasoningContent"));
        assert!(!opus_wire.contains("<thinking>"));

        let mut older = prior;
        older["model"] = json!("claude-sonnet-4.5");
        older["thinking"] = json!({"type":"enabled","budget_tokens":2048});
        let older_result = convert_request(&request(older)).unwrap();
        let older_wire = serde_json::to_string(&older_result.conversation_state).unwrap();
        assert!(!older_wire.contains("PRIOR_PLAN"), "{older_wire}");
        assert!(!older_wire.contains("reasoningContent"));
        assert!(older_wire.contains("\"content\":\"answer\""));
        assert!(!older_wire.contains("<thinking>"));

        let current_loop = request(json!({
            "model":"claude-sonnet-4.5",
            "max_tokens":1024,
            "stream":false,
            "tools":null,
            "tool_choice":null,
            "metadata":null,
            "thinking":{"type":"enabled","budget_tokens":2048},
            "messages":[
                {"role":"user","content":"first task"},
                {"role":"assistant","content":[
                    {"type":"thinking","thinking":"OLD_TURN_PLAN","signature":"sig"},
                    {"type":"text","text":"first task done"}
                ]},
                {"role":"user","content":"second task"},
                {"role":"assistant","content":[
                    {"type":"thinking","thinking":"CURRENT_LOOP_PLAN","signature":"sig"},
                    {"type":"tool_use","id":"toolu_m1a","name":"read_file","input":{}}
                ]},
                {"role":"user","content":[
                    {"type":"tool_result","tool_use_id":"toolu_m1a","content":"out"}
                ]}
            ]
        }));
        let loop_result = convert_request(&current_loop).unwrap();
        let loop_wire = serde_json::to_string(&loop_result.conversation_state).unwrap();
        assert!(loop_wire.contains("CURRENT_LOOP_PLAN"), "{loop_wire}");
        assert!(!loop_wire.contains("OLD_TURN_PLAN"), "{loop_wire}");
        assert!(loop_wire.contains("first task done"));
        assert!(!loop_wire.contains("<thinking>"));
        let current = loop_result
            .conversation_state
            .history
            .iter()
            .find_map(|m| match m {
                Message::Assistant(a)
                    if a.assistant_response_message
                        .tool_uses
                        .as_ref()
                        .is_some_and(|t| t.iter().any(|u| u.tool_use_id == "toolu_m1a")) =>
                {
                    Some(&a.assistant_response_message)
                }
                _ => None,
            })
            .expect("current tool turn");
        assert!(current.reasoning_content.is_some());
        assert_eq!(current.content, " ");
    }

    #[test]
    fn keep_thinking_false_omits_reasoning_without_writing_tags() {
        let m = message(json!([
            {"type":"thinking","thinking":"secret plan","signature":"sig"},
            {"type":"text","text":"answer"}
        ]));
        let dropped = merge_assistant_messages(&[&m], &mut HashMap::new(), false)
            .unwrap()
            .assistant_response_message;
        assert_eq!(dropped.content, "answer");
        assert!(dropped.reasoning_content.is_none());
        assert!(!dropped.content.contains("<thinking>"));
        assert!(!dropped.content.contains("secret"));
    }
}
