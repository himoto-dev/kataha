use bytes::BytesMut;
use lightway_expresslane::{
    ExpresslaneAead, ExpresslaneError, ExpresslaneKey, ExpresslaneResult, ExpresslaneSession,
    ExpresslaneVersion,
};

#[derive(Clone)]
struct ToyAead { k: [u8; 32] }
fn mix(h: &mut u64, b: u8) { *h ^= b as u64; *h = h.wrapping_mul(0x0000_0100_0000_01b3); }
fn keystream(k: &[u8;32], iv: &[u8;12], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8); let mut ctr = 0u64;
    while out.len() < len {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in k.iter().chain(iv.iter()) { mix(&mut h, *b); }
        for b in ctr.to_be_bytes().iter() { mix(&mut h, *b); }
        out.extend_from_slice(&h.to_be_bytes()); ctr += 1;
    }
    out.truncate(len); out
}
fn tag_of(k: &[u8;32], iv: &[u8;12], aad: &[u8], ct: &[u8]) -> [u8;16] {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in k.iter().chain(iv.iter()).chain(aad.iter()).chain(ct.iter()) { mix(&mut h, *b); }
    let mut h2 = h ^ 0x9e37_79b9_7f4a_7c15;
    for b in ct.iter().rev().chain(aad.iter().rev()) { mix(&mut h2, *b); }
    let mut t = [0u8;16]; t[..8].copy_from_slice(&h.to_be_bytes()); t[8..].copy_from_slice(&h2.to_be_bytes()); t
}
impl ExpresslaneAead for ToyAead {
    fn new(key: &ExpresslaneKey) -> ExpresslaneResult<Self> { Ok(ToyAead { k: key.0 }) }
    fn seal(&self, iv: [u8;12], pt: &[u8], aad: &[u8]) -> ExpresslaneResult<(BytesMut,[u8;16])> {
        let ks = keystream(&self.k, &iv, pt.len());
        let ct: Vec<u8> = pt.iter().zip(ks.iter()).map(|(p,x)| p^x).collect();
        let tag = tag_of(&self.k, &iv, aad, &ct);
        Ok((BytesMut::from(&ct[..]), tag))
    }
    fn open(&self, iv: [u8;12], ct: &[u8], aad: &[u8], tag: &[u8;16]) -> ExpresslaneResult<BytesMut> {
        if tag_of(&self.k, &iv, aad, ct) != *tag { return Err(ExpresslaneError::AuthFailed); }
        let ks = keystream(&self.k, &iv, ct.len());
        let pt: Vec<u8> = ct.iter().zip(ks.iter()).map(|(c,x)| c^x).collect();
        Ok(BytesMut::from(&pt[..]))
    }
}
const K: [u8;32] = [0x42u8;32];
fn sess() -> ExpresslaneSession<ToyAead> {
    let s = ExpresslaneSession::<ToyAead>::new(ExpresslaneVersion::Version2);
    s.update_peer_key(ExpresslaneKey::from(K)).unwrap();
    s
}
fn mk(counter: u64, sid: [u8;8], pt: &[u8], encoded: bool) -> Vec<u8> {
    let iv = [9u8;12];
    let sender = ExpresslaneSession::<ToyAead>::new(ExpresslaneVersion::Version2);
    sender.update_next_self_key(ExpresslaneKey::from(K)).unwrap();
    sender.promote_self_key();
    let mut frame = vec![0u8; ExpresslaneSession::<ToyAead>::WIRE_OVERHEAD + pt.len()];
    let n = sender.encrypt_into(counter, sid, pt, iv, encoded, &mut frame).unwrap();
    assert_eq!(n, frame.len());
    frame
}
fn e(x: ExpresslaneResult<(BytesMut,bool)>) -> String {
    match x { Ok((pt,_)) => format!("Ok(pt={:?})", String::from_utf8_lossy(&pt)), Err(err) => err.to_string() }
}
fn main() {
    let sid = [1u8,2,3,4,5,6,7,8];
    let base = mk(7, sid, b"inside ip packet", true);

    let mut b = BytesMut::from(&base[..]);
    println!("1 valid                      -> {}  buf {}->{}", e(sess().try_from_wire(&mut b, sid)), base.len(), b.len());

    let s = sess();
    let mut b = BytesMut::from(&base[..]);
    let _ = s.try_from_wire(&mut b, sid);
    let mut b = BytesMut::from(&base[..]);
    println!("2 same frame twice           -> {}  buf unchanged={}", e(s.try_from_wire(&mut b, sid)), b.len()==base.len());

    let mut b = BytesMut::from(&base[..39]);
    println!("3 39 bytes                   -> {}", e(sess().try_from_wire(&mut b, sid)));

    let mut f = base.clone(); f[36..38].copy_from_slice(&65200u16.to_be_bytes());
    let mut b = BytesMut::from(&f[..]);
    println!("4 data_len=65200, buf 56     -> {}", e(sess().try_from_wire(&mut b, sid)));

    let mut f = base.clone(); f[36..38].copy_from_slice(&0u16.to_be_bytes());
    let mut b = BytesMut::from(&f[..]);
    println!("5 data_len=0, buf 56         -> {}", e(sess().try_from_wire(&mut b, sid)));

    let mut b = BytesMut::from(&base[..]);
    println!("6 foreign session_id         -> {}", e(sess().try_from_wire(&mut b, [0u8;8])));

    let mut f = base.clone(); f[20] ^= 0xFF;
    let mut b = BytesMut::from(&f[..]);
    println!("7 forged auth tag            -> {}", e(sess().try_from_wire(&mut b, sid)));

    let f = mk(0, sid, b"x", false);
    let mut b = BytesMut::from(&f[..]);
    println!("8 counter 0 (pre-AEAD)       -> {}", e(sess().try_from_wire(&mut b, sid)));

    let s = sess();
    let fmax = mk(u64::MAX, sid, b"x", false);
    let mut b = BytesMut::from(&fmax[..]);
    let r1 = e(s.try_from_wire(&mut b, sid));
    let f2 = mk(u64::MAX - 8191, sid, b"x", false);
    let mut b = BytesMut::from(&f2[..]);
    let r2 = e(s.try_from_wire(&mut b, sid));
    let f3 = mk(u64::MAX - 8192, sid, b"x", false);
    let mut b = BytesMut::from(&f3[..]);
    println!("9 window: MAX -> {} ; MAX-8191 -> {} ; MAX-8192 -> {}", r1, r2, e(s.try_from_wire(&mut b, sid)));

    let mut long = base.clone(); long.extend_from_slice(&[0xAA;64]);
    let mut b = BytesMut::from(&long[..]);
    let r = sess().try_from_wire(&mut b, sid);
    println!("10 valid + 64 junk bytes     -> ok={} remaining={} (only frame_len consumed)", r.is_ok(), b.len());

    // 11: every data_len value against a 56-byte buffer, all four version settings
    let mut refused = 0;
    for ver in [ExpresslaneVersion::Unknown, ExpresslaneVersion::Version1, ExpresslaneVersion::Version2] {
        for dl in 0u16..=65535 {
            let mut f = base.clone(); f[36..38].copy_from_slice(&dl.to_be_bytes());
            let s = ExpresslaneSession::<ToyAead>::new(ver);
            s.update_peer_key(ExpresslaneKey::from(K)).unwrap();
            let mut b = BytesMut::from(&f[..]);
            if s.try_from_wire(&mut b, sid).is_err() { refused += 1; }
        }
    }
    println!("11 196608 length-field trials -> {refused} refused, 0 panics");
}
