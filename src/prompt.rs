//! Render Ollama's Go-template fields first, then use GGUF chat templates for bare imports.
use crate::store::Model;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::fmt::Write;

pub fn embedding_only(model: &Model) -> bool {
    let family = model.details["family"].as_str().unwrap_or_default();
    family.contains("bert")
        || matches!(family, "nomic-bert" | "gemma-embedding" | "embeddinggemma")
        || model
            .model_info
            .get(format!("{family}.pooling_type"))
            .is_some()
}

pub fn text(v: &Value) -> Result<String> {
    match v {
        Value::String(t) => Ok(t.clone()),
        Value::Array(parts) => parts
            .iter()
            .map(|part| {
                ensure!(
                    matches!(
                        part["type"].as_str(),
                        Some("input_text" | "text" | "output_text")
                    ),
                    "only text messages are supported"
                );
                Ok(part["text"]
                    .as_str()
                    .context("text part is missing text")?
                    .to_owned())
            })
            .collect(),
        _ => bail!("expected text content"),
    }
}

fn conversation(m: &Model, b: &Value) -> Result<(String, Vec<Value>)> {
    let mut system = b["system"].as_str().unwrap_or(&m.system).to_owned();
    let mut msgs = m.messages.clone();
    if let Some(list) = b["messages"].as_array() {
        msgs.extend_from_slice(list);
    } else {
        msgs.push(json!({"role":"user","content": b["prompt"].as_str().context("prompt must be a string")?}));
    }
    ensure!(msgs.len() <= 4096, "too many messages");
    let mut result = Vec::new();
    let mut explicit = false;
    for msg in msgs {
        let role = msg["role"].as_str().context("missing message role")?;
        ensure!(
            msg["images"].as_array().is_none_or(Vec::is_empty),
            "image input is not supported"
        );
        ensure!(
            msg["tool_calls"].as_array().is_none_or(Vec::is_empty),
            "tool calls are not supported"
        );
        let content = text(&msg["content"])?;
        match role{
            "system"|"developer"=>{
                if !explicit{system.clear();explicit=true;}
                if !system.is_empty(){system.push('\n');}
                system.push_str(&content);
            },
            "user"|"assistant" => result.push(json!({"Role":role,"Content":content,"Thinking":msg["thinking"].as_str().unwrap_or_default(),"ToolCalls":[]})),
            _=>bail!("unsupported role: {role}"),
        }
    }
    Ok((system, result))
}

struct Limited(String);
impl Write for Limited {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.0.len() + s.len() > 4_194_304 {
            return Err(std::fmt::Error);
        }
        self.0.push_str(s);
        Ok(())
    }
}

fn from_template(template: &str, system: &str, msgs: &[Value], b: &Value) -> Result<String> {
    ensure!(template.len() <= 131072, "template is too long");
    let mut all = msgs.to_owned();
    // Some templates read System explicitly, others expect it in Messages.
    if !system.is_empty() && !template.contains(".System") {
        all.insert(0, json!({"Role":"system","Content":system,"ToolCalls":[]}));
    }
    let compiled = gotmpl::Template::new("chat")
        .max_range_iters(16384)
        .parse(template)?;
    let mut buf = Limited(String::new());
    let mut render = |prompt: &str, response: &str, sys: &str| -> Result<()> {
        let data = gotmpl::to_value(&json!({
            "System":sys,"Prompt":prompt,"Response":response,"Messages":all,
            "Suffix":b["suffix"].as_str().unwrap_or_default(),"Tools":[],
            "Think":b["think"].as_bool().unwrap_or(false),"IsThinkSet":b.get("think").is_some()
        }))?;
        compiled.execute_fmt(&mut buf, &data)?;
        Ok(())
    };
    if template.contains(".Messages") {
        render(
            msgs.last()
                .and_then(|m| m["Content"].as_str())
                .unwrap_or_default(),
            "",
            system,
        )?;
    } else {
        let mut sys = system;
        let mut prompt = String::new();
        for msg in msgs {
            let s = msg["Content"].as_str().unwrap_or_default();
            if msg["Role"] == "assistant" {
                render(&prompt, s, sys)?;
                sys = "";
                prompt.clear();
            } else {
                if !prompt.is_empty() {
                    prompt.push('\n');
                }
                prompt.push_str(s);
            }
        }
        if !prompt.is_empty() || msgs.is_empty() {
            render(&prompt, "", sys)?;
        }
    }
    Ok(buf.0)
}

pub(crate) enum ExternalPrompt {
    Text(String),
    Messages(Value),
}

/// The external official server owns GGUF chat-template evaluation. Explicit
/// Modelfile templates and raw prompts remain Rust-side text preparation.
pub(crate) fn build_external(m: &Model, b: &Value) -> Result<ExternalPrompt> {
    if b["raw"] == true {
        ensure!(
            b["suffix"].is_null() && b["template"].is_null() && b["system"].is_null(),
            "raw cannot be combined with suffix, template or system"
        );
        return Ok(ExternalPrompt::Text(
            b["prompt"]
                .as_str()
                .context("raw requires a string prompt")?
                .to_owned(),
        ));
    }
    let (system, mut msgs) = conversation(m, b)?;
    let tpl = b["template"].as_str().unwrap_or(&m.template);
    if b["suffix"].is_string() {
        ensure!(tpl.contains(".Suffix"), "model lacks a suffix template");
    }
    if !tpl.is_empty() {
        return Ok(ExternalPrompt::Text(
            from_template(tpl, &system, &msgs, b).context("rendering Modelfile TEMPLATE")?,
        ));
    }
    if !system.is_empty() {
        msgs.insert(0, json!({"Role":"system","Content":system}));
    }
    Ok(ExternalPrompt::Messages(Value::Array(
        msgs.into_iter()
            .map(|m| json!({"role":m["Role"],"content":m["Content"]}))
            .collect(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn render_messages() {
        let b = json!({"messages":[{"role":"system","content":"override"},{"role":"user","content":"一"},{"role":"assistant","content":"二"},{"role":"user","content":"三"}]});
        let m = Model {
            system: "default".into(),
            ..Model::default()
        };
        let (sys, msgs) = conversation(&m, &b).unwrap();
        let t = "{{.System}}|{{range .Messages}}{{.Role}}={{.Content}};{{end}}";
        assert_eq!(
            from_template(t, &sys, &msgs, &b).unwrap(),
            "override|user=一;assistant=二;user=三;"
        );
        let t = "{{.System}}<{{.Prompt}}>{{.Response}}";
        assert_eq!(
            from_template(t, &sys, &msgs, &b).unwrap(),
            "override<一>二<三>"
        );
    }
    #[test]
    fn reject_images() {
        assert!(text(&json!([{"type":"image_url"}])).is_err());
    }
}
