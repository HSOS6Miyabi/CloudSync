//! Known answers for the protocol-only digests. Run on each supported ISA.
//! The independently specified million-'a' messages span many update calls.
use protocol_digest::Digest;

fn check(input: &[u8], expected: [&str; 3]) {
    for chunk in [63, 64, 65, 65536] {
        let mut md5 = protocol_digest::Md5::new();
        let mut sha1 = protocol_digest::Sha1::new();
        let mut sha256 = protocol_digest::Sha256::new();
        for bytes in input.chunks(chunk) {
            md5.update(bytes);
            sha1.update(bytes);
            sha256.update(bytes);
        }
        assert_eq!(hex::encode(md5.finalize()), expected[0]);
        assert_eq!(hex::encode(sha1.finalize()), expected[1]);
        assert_eq!(hex::encode(sha256.finalize()), expected[2]);
    }
}

#[test]
fn protocol_digests_match_known_answers_across_buffer_boundaries() {
    check(b"", [
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ]);
    check(b"abc", [
        "900150983cd24fb0d6963f7d28e17f72",
        "a9993e364706816aba3e25717850c26c9cd0d89d",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ]);
    let input = vec![b'a'; 1_000_001];
    check(&input[1..], [
        "7707d6ae4e027c70eea2a935c2296f21",
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    ]);
}
