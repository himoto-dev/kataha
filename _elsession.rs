#![no_main]
//! Fuzz target for lightway_expresslane::session::ExpresslaneSession::try_from_wire.
//!
//! No shim: the whole path is reachable from outside the crate.
//!   ExpresslaneSession::new is pub, update_peer_key is pub, ExpresslaneKey is
//!   pub with a pub field, and ExpresslaneAead is a pub trait so the harness
//!   can supply its own backend. Nothing in the crate is modified.
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use lightway_expresslane::{
    ExpresslaneAead, ExpresslaneError, ExpresslaneKey, ExpresslaneResult, ExpresslaneSession,
    ExpresslaneVersion,
};

/// Deterministic stand-in for AES-256-GCM. It is not a cipher and makes no
/// security claim: it exists so the target drives session.rs framing without
/// dragging a crypto backend in. It honors the same contract the aead.rs doc
/// comment gives to open(): a tag mismatch is AuthFailed, nothing returned.
#[derive(Clone)]
struct ToyAead {
    k: [u8; 32],
}

fn mix(h: &mut u64, b: u8) {
    *h ^= b as u64;
    *h = h.wrapping_mul(0x0000_0100_0000_01b3);
}

fn keystream(k: &[u8; 32], iv: &[u8; 12], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    let mut ctr = 0u64;
    while out.len() < len {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in k.iter().chain(iv.iter()) {
            mix(&mut h, *b);
        }
        for b in ctr.to_be_bytes().iter() {
            mix(&mut h, *b);
        }
        out.extend_from_slice(&h.to_be_bytes());
        ctr = ctr.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn tag_of(k: &[u8; 32], iv: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in k.iter().chain(iv.iter()).chain(aad.iter()).chain(ct.iter()) {
        mix(&mut h, *b);
    }
    let mut h2 = h ^ 0x9e37_79b9_7f4a_7c15;
    for b in ct.iter().rev().chain(aad.iter().rev()) {
        mix(&mut h2, *b);
    }
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&h.to_be_bytes());
    t[8..].copy_from_slice(&h2.to_be_bytes());
    t
}

impl ExpresslaneAead for ToyAead {
    fn new(key: &ExpresslaneKey) -> ExpresslaneResult<Self> {
        Ok(ToyAead { k: key.0 })
    }

    fn seal(
        &self,
        iv: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> ExpresslaneResult<(BytesMut, [u8; 16])> {
        let ks = keystream(&self.k, &iv, plaintext.len());
        let ct: Vec<u8> = plaintext.iter().zip(ks.iter()).map(|(p, x)| p ^ x).collect();
        let tag = tag_of(&self.k, &iv, aad, &ct);
        Ok((BytesMut::from(&ct[..]), tag))
    }

    fn open(
        &self,
        iv: [u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
        tag: &[u8; 16],
    ) -> ExpresslaneResult<BytesMut> {
        if tag_of(&self.k, &iv, aad, ciphertext) != *tag {
            return Err(ExpresslaneError::AuthFailed);
        }
        let ks = keystream(&self.k, &iv, ciphertext.len());
        let pt: Vec<u8> = ciphertext.iter().zip(ks.iter()).map(|(c, x)| c ^ x).collect();
        Ok(BytesMut::from(&pt[..]))
    }
}

/// Mirrors session.rs::build_aad, which is private.
fn aad_for(version: ExpresslaneVersion, sid: &[u8; 8], counter: u64, flags: u16) -> Vec<u8> {
    let mut aad = Vec::with_capacity(18);
    aad.extend_from_slice(sid);
    aad.extend_from_slice(&counter.to_be_bytes());
    if version >= ExpresslaneVersion::Version2 {
        aad.extend_from_slice(&flags.to_be_bytes());
    }
    aad
}

/// Fixed test key: the session under test and its peer both hold it.
const TEST_KEY: [u8; 32] = [0x42u8; 32];

fn make_session(version: ExpresslaneVersion) -> ExpresslaneSession<ToyAead> {
    let s = ExpresslaneSession::<ToyAead>::new(version);
    s.update_peer_key(ExpresslaneKey::from(TEST_KEY))
        .expect("test key installs");
    s
}

fuzz_target!(|data: &[u8]| {
    // Layout: session_id(8) | ctl(1) | rest
    if data.len() < 9 {
        return;
    }
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&data[..8]);
    let ctl = data[8];
    let rest = &data[9..];

    let version = match ctl % 3 {
        0 => ExpresslaneVersion::Unknown,
        1 => ExpresslaneVersion::Version1,
        _ => ExpresslaneVersion::Version2,
    };

    // --- mode A: the raw bytes are the wire frame (error paths, forged tags) ---
    {
        let session = make_session(version);
        let mut buf = BytesMut::from(rest);
        let _ = session.try_from_wire(&mut buf, sid);
    }

    // --- mode B: a frame this session peer key authenticates, so the success
    //     path, the replay commit and buf.advance() are reachable ---
    if ctl & 0x80 != 0 && rest.len() >= 22 {
        let mut c = [0u8; 8];
        c.copy_from_slice(&rest[..8]);
        let counter = u64::from_be_bytes(c);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&rest[8..20]);
        let encoded = rest[20] & 1 != 0;
        let flags: u16 = u16::from(encoded) << 15;
        let plaintext = &rest[22..];
        let _aad = aad_for(version, &sid, counter, flags);

        let sender = make_session(version);
        sender
            .update_next_self_key(ExpresslaneKey::from(TEST_KEY))
            .expect("test key stages");
        sender.promote_self_key();

        // Build the frame with the crate own TX path, so the bytes fed to
        // try_from_wire are exactly what the wire format requires.
        let frame_len = ExpresslaneSession::<ToyAead>::WIRE_OVERHEAD + plaintext.len();
        let mut frame = vec![0u8; frame_len];
        if sender
            .encrypt_into(counter, sid, plaintext, iv, encoded, &mut frame)
            .is_ok()
        {
            // Optional corruption of the 16-bit length field, to drive the
            // short-buffer branch with a frame that would otherwise authenticate.
            if ctl & 0x40 != 0 {
                let fake_len = u16::from_be_bytes([rest[20], rest[21]]);
                frame[36..38].copy_from_slice(&fake_len.to_be_bytes());
            }
            let session = make_session(version);
            let mut buf = BytesMut::from(&frame[..]);
            let _ = session.try_from_wire(&mut buf, sid);
            // Same frame twice: exercises commit() already-seen rejection.
            let mut buf2 = BytesMut::from(&frame[..]);
            let _ = session.try_from_wire(&mut buf2, sid);
        }
    }
});
