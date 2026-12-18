//! Official Phira score token encoder (`encode_record`).
//!
//! The payload layout, `custom_enc`, HMAC and raw DEFLATE pipeline are a port of
//! the closed-source official implementation. The `anticheat_*` fields are
//! placeholders: the Pro client does not contain the official input verifier,
//! so callers currently pass 0/false (a clean-game state).

use flate2::{write::DeflateEncoder, Compression};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::Write;

type HmacSha256 = Hmac<Sha256>;

pub const HMAC_KEY: &[u8] = b"KTCfLeu6d6gq957WOEyj-light";

fn bitrev4(x: usize) -> usize {
    let mut r = 0usize;
    for b in 0..4 {
        r |= ((x >> b) & 1) << (3 - b);
    }
    r
}

/// The closed-source `custom_enc`: pad to the next 16-byte boundary plus one
/// extra block, then apply a subset-zeta transform (mod 256) plus a 4-bit
/// index bit-reversal to every 16-byte block.
fn custom_enc(input: &[u8]) -> Vec<u8> {
    let n = input.len();
    let new_len = (n & !15) + 16;
    let pad = (n & 15) as u8;
    let mut v = input.to_vec();
    v.resize(new_len, pad);
    for block in v.chunks_exact_mut(16) {
        let x: [u8; 16] = block.try_into().unwrap();
        let mut y = [0u8; 16];
        for i in 0..16 {
            let mut s = 0u16;
            for j in 0..16 {
                if bitrev4(j) & !i == 0 {
                    s += x[j] as u16;
                }
            }
            y[i] = (s & 0xff) as u8;
        }
        block.copy_from_slice(&y);
    }
    v
}

fn quantize_fixed14(x: f64) -> u64 {
    (x.abs() * 16384.0) as u64
}

pub struct RecordInput {
    pub player: i32,
    pub chart: i32,
    /// Sum of squared timing errors divided by `judge_num_notes`.
    pub variance: f64,
    pub mods: u32,
    pub max_combo: u32,
    pub counts: [u32; 4], // perfect, good, bad, miss
    pub speed: f32,
    /// SHA-256 of the original chart file bytes.
    pub chart_hash: [u8; 32],
    /// Number of non-fake notes obtained by iterating the chart lines.
    pub chart_note_count: u32,
    /// Number of notes the judge actually judged against.
    pub judge_num_notes: u32,
    pub judge_last_time: f64,
    /// The three 7-bit random values. Only the low 7 bits are used; the LSB
    /// is replaced by the computed flags.
    pub nonce: [u8; 3],
    /// bss 0x1bc927c (anti-cheat state; 0 for a clean game).
    pub anticheat_u32: u32,
    /// bss 0x1bc9280 (anti-cheat flag; false for a clean game).
    pub anticheat_flag1: bool,
    /// bss 0x1bc9281 (anti-cheat flag; false for a clean game).
    pub anticheat_flag2: bool,
}

pub fn encode_record(input: &RecordInput) -> Vec<u8> {
    let mut p = Vec::with_capacity(92);

    p.push(3);
    p.extend_from_slice(&input.player.to_le_bytes());
    p.extend_from_slice(&input.chart.to_be_bytes());
    p.extend_from_slice(&input.variance.to_bits().to_le_bytes());
    p.extend_from_slice(&input.mods.to_le_bytes());

    let last_time_zero = quantize_fixed14(input.judge_last_time) == 0;
    let speed_below_one = ((input.speed as f64 * 16384.0) as u64) < 0x4000;
    let note_mismatch = input.chart_note_count != input.judge_num_notes;
    let flags = [last_time_zero, speed_below_one, note_mismatch];
    for i in 0..3 {
        p.push((input.nonce[i] & 0xfe) | flags[i] as u8);
    }

    p.extend_from_slice(&input.anticheat_u32.to_le_bytes());
    p.push(0xd8 + input.anticheat_flag1 as u8);
    p.extend_from_slice(&input.max_combo.to_le_bytes());
    for c in input.counts {
        p.extend_from_slice(&c.to_le_bytes());
    }

    let speed_byte = (((input.speed * 20.0).trunc() as i64) * 5).min(200) as u8;
    p.push(speed_byte);
    p.extend_from_slice(&input.chart_hash);
    p.push(0x74 + input.anticheat_flag1 as u8);
    p.push(0xd2 + input.anticheat_flag2 as u8);
    p.extend_from_slice(&input.chart_note_count.to_le_bytes());
    p.extend_from_slice(&input.mods.to_le_bytes());
    debug_assert_eq!(p.len(), 92);

    let transformed = custom_enc(&p);
    let mut mac = HmacSha256::new_from_slice(HMAC_KEY).unwrap();
    mac.update(&transformed);
    let tag = mac.finalize().into_bytes();

    let mut body = transformed;
    body.extend_from_slice(&tag);

    let mut enc = DeflateEncoder::new(Vec::new(), Compression::new(4));
    enc.write_all(&body).unwrap();
    enc.finish().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a04_synthetic_token_matches_official_library() {
        // Recovered from the official `encode_record` call with a synthetic
        // GameScene: player=123, chart=456, all zeroed except speed=1.0, and
        // the nonce bytes 8d 0c 50 produced by the official RNG in that run.
        use sha2::Digest;
        let empty_hash: [u8; 32] = Sha256::digest(&[]).into();
        let input = RecordInput {
            player: 123,
            chart: 456,
            variance: f64::NAN,
            mods: 0,
            max_combo: 0,
            counts: [0; 4],
            speed: 1.0,
            chart_hash: empty_hash,
            chart_note_count: 0,
            judge_num_notes: 0,
            judge_last_time: 0.0,
            nonce: [0x8d, 0x0c, 0x50],
            anticheat_u32: 0,
            anticheat_flag1: false,
            anticheat_flag2: false,
        };
        let token = encode_record(&input);
        let expected = "0180007fff03cb03cb03cb03cb7e467e467e467f3f7f7f7f577f7f8b637f7f0ce47f7f684000000000000000000000000000000000001cc4d4e3993f8264946a56f7bc911ab94cfa26e01785cdddbc0295b2cad66cb8b8b8c42c2c2c440d0d0d2553535383c196986e2e1f2dbd31f09cf6c4bb0d9a5fad6eab40961737f7754712720df3b8";
        let got: String = token.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, expected);
    }
}
