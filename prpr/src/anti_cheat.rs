//! Port of the official touch-input anti-cheat state update.
//!
//! The official client updates a global u32 on every MotionEvent. The token
//! carries that final value. The Pro build's `preprocessInput` is a 4-byte
//! stub, so this module at least generates the same state chain from the
//! event timestamp. The flag checks are left clean (false); a normal play has
//! no mismatch flags.

use std::sync::atomic::{AtomicU32, Ordering};

static STATE: AtomicU32 = AtomicU32::new(0);

pub fn reset() {
    STATE.store(0, Ordering::Release);
}

pub fn on_input(time: u32) {
    let w21 = ((time ^ 0x3f).wrapping_add(1)) & 0x7fff_ffff;
    let old = STATE.fetch_and(!0x4000_0000, Ordering::AcqRel);

    let w8 = u32::from(old != 0 && w21 != 0);
    let mut diff = old ^ w21;
    diff |= diff >> 8;
    diff |= diff >> 4;
    diff |= diff >> 2;
    diff |= diff >> 1;

    let index = ((0u32.wrapping_sub(w8) & 3) & diff) as usize;
    const TABLE: [u8; 4] = [0x32, 0x98, 0x68, 0xea];
    let high = TABLE[index & 3] ^ 0x32;

    STATE.store(w21 | ((high as u32) << 24), Ordering::Release);
}

pub fn snapshot() -> (u32, bool, bool) {
    (STATE.load(Ordering::Acquire), false, false)
}
