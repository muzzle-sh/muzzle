//! Session randomness that fails loudly (CLI-RUN-008): a fallback value would be predictable,
//! a sigil an agent could guess or a slot marker it could forge.

/// Fill `b` from the OS random source.
pub fn os_random(b: &mut [u8]) -> Result<(), String> {
    getrandom::fill(b).map_err(|e| e.to_string())
}

/// The session sigil: 4 random characters from an unambiguous alphabet (GATE-UI-002), or the
/// random source's error, never a fixed value.
// @spec CLI-RUN-008
pub fn sigil_from(fill: impl FnOnce(&mut [u8]) -> Result<(), String>) -> Result<String, String> {
    const A: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";
    let mut b = [0u8; 4];
    fill(&mut b)?;
    Ok(b.iter().map(|x| A[*x as usize % A.len()] as char).collect())
}

/// The install nonce: 16 random bytes as hex, or the random source's error.
pub fn nonce_from(fill: impl FnOnce(&mut [u8]) -> Result<(), String>) -> Result<String, String> {
    let mut b = [0u8; 16];
    fill(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}
