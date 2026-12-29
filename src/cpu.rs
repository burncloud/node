//! Rust control plane has no embedded native inference ISA floor.
//! The verified official external executable selects its supported CPU
//! implementation at launch. This function is not proof of engine readiness.
pub fn require_inference_cpu() -> anyhow::Result<()> {
    Ok(())
}
