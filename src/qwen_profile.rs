//! Fixed Qwen3-4B first-edition shared serving boundary. The Router
//! independently verifies canonical billing. For this fixed shared profile,
//! distinguish actual sampled engine counters from the visible-text count
//! obtained using the same verified external engine tokenizer.
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) const WEIGHT_DIGEST: &str =
    "sha256:7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5";
pub(crate) const TEMPLATE_DIGEST: &str =
    "sha256:57f1fd00f0013a2be96aa79b857391f27e23df5b5f847072b524c897e24d0361";
pub(crate) const TOKENIZER_REFERENCE_DIGEST: &str =
    "sha256:aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4";
pub(crate) const CONTEXT: usize = 4096;
const BODY_LIMIT: usize = 16_384;
// Exact 26 added tokens from the independently hash-checked public
// Qwen3-4B tokenizer.json revision 1cfa9a7208912126459214e8b04321603b3df60c.
// Never accept them as shared user text, including non-special added tokens.
const RESERVED: [&str; 26] = [
    "<|endoftext|>",
    "<|im_start|>",
    "<|im_end|>",
    "<|object_ref_start|>",
    "<|object_ref_end|>",
    "<|box_start|>",
    "<|box_end|>",
    "<|quad_start|>",
    "<|quad_end|>",
    "<|vision_start|>",
    "<|vision_end|>",
    "<|vision_pad|>",
    "<|image_pad|>",
    "<|video_pad|>",
    "<tool_call>",
    "</tool_call>",
    "<|fim_prefix|>",
    "<|fim_middle|>",
    "<|fim_suffix|>",
    "<|fim_pad|>",
    "<|repo_name|>",
    "<|file_sep|>",
    "<tool_response>",
    "</tool_response>",
    "<think>",
    "</think>",
];

pub(crate) fn fixed(digest: &str) -> bool {
    digest == WEIGHT_DIGEST
}

pub(crate) fn template_digest(info: &Value) -> Option<String> {
    let template = info["tokenizer.chat_template"].as_str()?;
    Some(format!("sha256:{:x}", Sha256::digest(template.as_bytes())))
}

pub(crate) fn valid_model(model: &crate::store::Model) -> bool {
    model.template.is_empty()
        && model.system.is_empty()
        && model.messages.is_empty()
        && (model.parameters["num_ctx"].is_null()
            || model.parameters["num_ctx"].as_u64() == Some(CONTEXT as u64))
        && model.details["quantization_level"] == "Q4_K_M"
        && template_digest(&model.model_info).as_deref() == Some(TEMPLATE_DIGEST)
}

pub(crate) fn valid_messages(messages: &Value) -> bool {
    let Some(messages) = messages.as_array().filter(|m| (1..=64).contains(&m.len())) else {
        return false;
    };
    let mut next = "user";
    let mut budget = BODY_LIMIT;
    for (i, turn) in messages.iter().enumerate() {
        let (Some(role), Some(content)) = (turn["role"].as_str(), turn["content"].as_str()) else {
            return false;
        };
        if role == next {
            next = if role == "user" { "assistant" } else { "user" };
        } else if i != 0 || role != "system" {
            return false;
        }
        let Some(remaining) = budget.checked_sub(content.len()) else {
            return false;
        };
        budget = remaining;
        if RESERVED.iter().any(|token| content.contains(token)) {
            return false;
        }
    }
    next == "assistant"
}

/// Hold only a possible suffix of a reserved marker across stream chunks.
/// If a real generated marker occurs, fail the request, never strip it and
/// report successful completion. The engine's actual token counters remain
/// untouched. No customer text is included in the error.
#[derive(Default)]
pub(crate) struct VisibleGuard {
    pending: String,
}
impl VisibleGuard {
    pub(crate) fn push(&mut self, delta: &str) -> anyhow::Result<String> {
        self.pending.push_str(delta);
        anyhow::ensure!(
            !RESERVED.iter().any(|marker| self.pending.contains(marker)),
            "fixed shared model emitted a reserved marker"
        );
        let keep = RESERVED
            .iter()
            .flat_map(|marker| (1..marker.len()).map(move |n| &marker[..n]))
            .filter(|prefix| self.pending.ends_with(prefix))
            .map(str::len)
            .max()
            .unwrap_or(0);
        // Markers are ASCII, so retaining their suffix never bisects UTF-8.
        let end = self.pending.len() - keep;
        Ok(self.pending.drain(..end).collect())
    }
    pub(crate) fn finish(self) -> String {
        self.pending
    }
}

/// Collect only the complete visible text emitted on the fixed shared path.
/// Retokenize once after the terminal, never individual transport fragments.
pub(crate) fn append_visible_text(buffer: &mut String, delta: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        buffer
            .len()
            .checked_add(delta.len())
            .is_some_and(|n| n <= BODY_LIMIT),
        "fixed shared visible output exceeds verified text budget"
    );
    buffer.push_str(delta);
    Ok(())
}

pub(crate) fn token_observation(
    sampled: usize,
    visible_ids: &[u64],
    limit: usize,
    stop: &str,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        sampled > 0
            && sampled <= limit
            && !visible_ids.is_empty()
            && visible_ids.len() <= limit
            && visible_ids.iter().all(|id| *id < 151_643)
            && matches!(stop, "eos" | "word" | "limit"),
        "invalid verified fixed shared visible token count"
    );
    Ok(serde_json::json!({
        "schema":1,
        "contract":"fixed-qwen-visible-text-v1",
        "sampled_output_tokens":sampled,
        "visible_output_tokens":visible_ids.len(),
        "engine_stop_type":stop
    }))
}

pub(crate) fn context_allows(prompt: usize, requested: i32, actual_context: usize) -> bool {
    usize::try_from(requested)
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| prompt.checked_add(n))
        .is_some_and(|total| total <= actual_context.min(CONTEXT))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn fixed_shared_roles_markers_and_context_bound() {
        assert!(valid_messages(&json!([{"role":"user","content":"中英文"}])));
        assert!(valid_messages(
            &json!([{"role":"system","content":"plain"},{"role":"user","content":"a"},{"role":"assistant","content":"b"},{"role":"user","content":"c"}])
        ));
        for bad in [
            json!([{"role":"assistant","content":"first"}]),
            json!([{"role":"system","content":"only"}]),
            json!([{"role":"user","content":"a"},{"role":"user","content":"b"}]),
            json!([{"role":"user","content":"a"},{"role":"assistant","content":"end"}]),
            json!([{"role":"user","content":"文".repeat(5462)}]),
        ] {
            assert!(!valid_messages(&bad));
        }
        for marker in RESERVED {
            assert!(!valid_messages(
                &json!([{"role":"user","content":format!("x{marker}y")}])
            ));
        }
        assert!(context_allows(4032, 64, 4096));
        assert!(!context_allows(4033, 64, 4096));
        assert!(!context_allows(2048, -1, 4096));
        assert!(!context_allows(2048, 1, 2048));
        assert!(!context_allows(4096, 1, 8192));
        assert!(!context_allows(usize::MAX, 1, 4096));
    }
    #[test]
    fn visible_marker_is_rejected_across_chunks_without_stripping_success() -> anyhow::Result<()> {
        let mut good = VisibleGuard::default();
        assert_eq!(good.push("中文 <")?, "中文 ");
        assert_eq!(good.push("ok")?, "<ok");
        assert_eq!(good.push("!")?, "!");
        assert_eq!(good.finish(), "");
        for marker in RESERVED {
            for split in 1..marker.len() {
                let mut guard = VisibleGuard::default();
                assert_eq!(guard.push(&format!("safe {}", &marker[..split]))?, "safe ");
                assert!(guard.push(&marker[split..]).is_err());
            }
        }
        let mut partial = VisibleGuard::default();
        assert_eq!(partial.push("x <")?, "x ");
        assert_eq!(partial.finish(), "<");
        Ok(())
    }
    #[test]
    fn visible_count_keeps_sampled_work_and_checks_limits_without_subtraction() -> anyhow::Result<()>
    {
        let ids = [4913, 9217, 788, 220, 20, 21, 92];
        let observation = token_observation(8, &ids, 16, "eos")?;
        assert_eq!(observation["sampled_output_tokens"], 8);
        assert_eq!(observation["visible_output_tokens"], 7);
        assert_eq!(
            token_observation(1, &[4913], 1, "limit")?["visible_output_tokens"],
            1
        );
        // Different valid segmentation is not automatically subtracted.
        assert_eq!(
            token_observation(2, &[1, 2, 3], 4, "word")?["visible_output_tokens"],
            3
        );
        assert!(token_observation(1, &[], 2, "eos").is_err());
        assert!(token_observation(1, &[151645], 2, "eos").is_err());
        assert!(token_observation(1, &[1, 2, 3], 2, "word").is_err());
        assert!(token_observation(1, &[1], 2, "invalid").is_err());
        let mut visible = String::new();
        append_visible_text(&mut visible, "中文 ")?;
        append_visible_text(&mut visible, "{\"answer\": 56}")?;
        assert_eq!(visible, "中文 {\"answer\": 56}");
        assert!(append_visible_text(&mut visible, &"x".repeat(16_384)).is_err());
        assert_eq!(visible, "中文 {\"answer\": 56}");
        Ok(())
    }

    #[test]
    fn template_digest_is_exact_byte_identity() {
        assert_eq!(
            template_digest(&json!({"tokenizer.chat_template":"abc"})).unwrap(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(
            template_digest(&json!({"tokenizer.chat_template":"abc
"})),
            template_digest(&json!({"tokenizer.chat_template":"abc"}))
        );
        assert!(template_digest(&json!({"tokenizer.chat_template":[]})).is_none());
    }
}
