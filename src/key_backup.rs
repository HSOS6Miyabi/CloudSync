//! Portable backup for one content password and an optional second password.
//! Sealing and opening never consume local metadata. The separate validation
//! request returns only a match category, never the stored binding or secrets.
#[cfg(windows)]
#[path = "key_recovery.rs"]
mod recovery;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CSKEYBAK";
const VERSION: u8 = 1;
const SALT: usize = 16;
const NONCE: usize = 12;
const TAG: usize = 16;
const HEADER: usize = MAGIC.len() + 1 + SALT + NONCE;
const MAX_SECRET: usize = 4096;
const MAX_FILE: usize = 16 * 1024;
const MAX_BODY: usize = 8 + 2 * MAX_SECRET;
type PrivateBytes = Zeroizing<Vec<u8>>;

// One fixed suite per version. Never accept attacker-chosen scrypt costs.
fn derive(password: &[u8], salt: &[u8]) -> Option<LessSafeKey> {
    let params = scrypt::Params::new(17, 8, 1).ok()?;
    let mut raw = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password, salt, &params, &mut raw[..]).ok()?;
    Some(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw[..]).ok()?))
}

fn field<'a>(input: &mut &'a [u8], max: usize) -> Option<&'a [u8]> {
    let data = *input;
    let n = u32::from_le_bytes(data.get(..4)?.try_into().ok()?) as usize;
    if n > max { return None; }
    let bytes = data.get(4..4 + n)?;
    *input = &data[4 + n..];
    Some(bytes)
}

fn text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

fn pair(mut body: &[u8]) -> Option<(&[u8], &[u8])> {
    let first = field(&mut body, MAX_SECRET)?;
    let second = field(&mut body, MAX_SECRET)?;
    (body.is_empty() && !first.is_empty() && text(first) && text(second))
        .then_some((first, second))
}

fn seal(password: &[u8], body: &[u8]) -> Option<PrivateBytes> {
    pair(body)?;
    let mut output = Zeroizing::new(Vec::with_capacity(HEADER + body.len() + TAG));
    output.extend_from_slice(MAGIC);
    output.push(VERSION);
    output.resize(HEADER, 0);
    getrandom::fill(&mut output[MAGIC.len() + 1..]).ok()?;
    output.extend_from_slice(body);
    let (header, plaintext) = output.split_at_mut(HEADER);
    let key = derive(password, &header[MAGIC.len() + 1..HEADER - NONCE])?;
    let nonce = Nonce::try_assume_unique_for_key(&header[HEADER - NONCE..]).ok()?;
    let tag = key.seal_in_place_separate_tag(nonce, Aad::from(&header[..]), plaintext).ok()?;
    output.extend_from_slice(tag.as_ref());
    Some(output)
}

fn open(password: &[u8], file: &[u8]) -> Option<PrivateBytes> {
    if !(HEADER + 9 + TAG..=HEADER + MAX_BODY + TAG).contains(&file.len())
        || !file.starts_with(MAGIC) || file[MAGIC.len()] != VERSION {
        return None;
    }
    let (header, encrypted) = file.split_at(HEADER);
    let key = derive(password, &header[MAGIC.len() + 1..HEADER - NONCE])?;
    let nonce = Nonce::try_assume_unique_for_key(&header[HEADER - NONCE..]).ok()?;
    let mut body = Zeroizing::new(encrypted.to_vec());
    let plain = key.open_in_place(nonce, Aad::from(header), &mut body[..]).ok()?;
    pair(plain)?;
    let len = plain.len();
    body.truncate(len);
    Some(body)
}

// CSIP 9: action byte, then four little-endian u32-prefixed byte strings.
// The middle two fields are also the authenticated backup body and the
// successful restore response. Do not surface a parsing or AEAD diagnostic.
fn process(payload: &[u8]) -> Option<PrivateBytes> {
    let (&action, mut rest) = payload.split_first()?;
    let password = field(&mut rest, 1024)?;
    if password.is_empty() || !text(password) { return None; }
    let fields = rest;
    let first = field(&mut rest, MAX_SECRET)?;
    let second = field(&mut rest, MAX_SECRET)?;
    let body = &fields[..fields.len() - rest.len()];
    let file = field(&mut rest, MAX_FILE)?;
    if !rest.is_empty() { return None; }
    match action {
        1 if file.is_empty() => seal(password, body),
        2 if first.is_empty() && second.is_empty() => open(password, file),
        _ => None,
    }
}

/// Only the memory-bound codec runs on the CPU pool. Keep its permit with
/// the job if the named pipe disconnects, bounding scrypt memory per server.
pub(crate) async fn dispatch(payload: PrivateBytes) -> Option<PrivateBytes> {
    static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let permit = SLOT.try_acquire().ok()?;
    #[cfg(windows)]
    let (payload, binding) = if payload.first() == Some(&3) {
        let (bytes, binding) = crate::transfer::dispatch::indexed(move || recovery::inspect(payload)).await.ok()??;
        (bytes, Some(binding))
    } else {
        (payload, None)
    };
    let (send, receive) = tokio::sync::oneshot::channel();
    rayon::spawn(move || {
        let result = std::panic::catch_unwind(|| {
            #[cfg(windows)]
            if let Some(binding) = binding { return binding.verify(&payload); }
            process(&payload)
        }).ok().flatten();
        drop(payload);
        drop(permit);
        let _ = send.send(result);
    });
    receive.await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wps365_sdk::transform::RcloneCrypt;

    const BACKUP: &[u8] = b"synthetic-backup-passphrase";
    const CONTENT: &str = "  synthetic encrypted file 密码  ";
    const SECOND: &str = "synthetic second password";

    fn request(action: u8, pass: &[u8], first: &[u8], second: &[u8], file: &[u8]) -> PrivateBytes {
        let mut wire = Zeroizing::new(vec![action]);
        for field in [pass, first, second, file] {
            wire.extend_from_slice(&(field.len() as u32).to_le_bytes());
            wire.extend_from_slice(field);
        }
        wire
    }

    async fn rpc(wire: PrivateBytes) -> Option<PrivateBytes> {
        use crate::desktop_ipc::*;
        let frame = private_backup_frame(wire).await.unwrap();
        let header = decode_response_header(&frame[..HEADER_LEN]).unwrap();
        assert_eq!(header.op, OP_KEY_BACKUP);
        assert_eq!(header.payload_len + HEADER_LEN, frame.len());
        if header.status != STATUS_OK {
            assert_eq!(header.status, STATUS_ERROR);
            assert!(&frame[HEADER_LEN..] == b"key-backup-failed");
            return None;
        }
        Some(Zeroizing::new(frame[HEADER_LEN..].to_vec()))
    }

    #[tokio::test]
    async fn key_backup_roundtrip_unlocks_existing_content_and_rejects_bad_auth() {
        let original = RcloneCrypt::new(CONTENT, Some(SECOND)).unwrap();
        let sample = b"owned synthetic pre-existing encrypted object";
        let mut old_file = Vec::new();
        original.encrypt(&sample[..], &mut old_file).unwrap();
        let file = rpc(request(1, BACKUP, CONTENT.as_bytes(), SECOND.as_bytes(), &[]))
            .await.unwrap();
        assert!(file.starts_with(MAGIC) && file.len() <= MAX_FILE);
        for secret in [BACKUP, CONTENT.as_bytes(), SECOND.as_bytes()] {
            assert!(!file.windows(secret.len()).any(|bytes| bytes == secret));
        }
        let body = rpc(request(2, BACKUP, &[], &[], &file)).await.unwrap();
        let (password, salt) = pair(&body).unwrap();
        let restored = RcloneCrypt::new(
            std::str::from_utf8(password).unwrap(),
            Some(std::str::from_utf8(salt).unwrap()),
        ).unwrap();
        let mut plain = Vec::new();
        restored.decrypt(&old_file[..], &mut plain).unwrap();
        assert_eq!(plain.as_slice(), &sample[..]);
        assert!(rpc(request(2, b"other synthetic passphrase", &[], &[], &file)).await.is_none());
        let mut tampered = file.clone();
        tampered[HEADER] ^= 1;
        assert!(rpc(request(2, BACKUP, &[], &[], &tampered)).await.is_none());
        let single = dispatch(request(1, BACKUP, CONTENT.as_bytes(), &[], &[])).await.unwrap();
        assert_ne!(&file[9..HEADER], &single[9..HEADER]);
        let recovered = dispatch(request(2, BACKUP, &[], &[], &single)).await.unwrap();
        assert_eq!(pair(&recovered), Some((CONTENT.as_bytes(), &[][..])));
    }

    #[test]
    fn key_backup_rejects_invalid_version_sizes_and_field_boundaries() {
        let mut future = vec![0; HEADER + 9 + TAG];
        future[..MAGIC.len()].copy_from_slice(MAGIC);
        future[MAGIC.len()] = VERSION + 1;
        assert!(process(&request(2, BACKUP, &[], &[], &future)).is_none());
        assert!(process(&request(2, BACKUP, &[], &[], &[0; MAX_FILE + 1])).is_none());
        assert!(process(&request(1, BACKUP, &[b'a'; MAX_SECRET + 1], &[], &[])).is_none());
        assert!(process(&request(1, BACKUP, &[], b"second", &[])).is_none());
        assert!(process(&request(1, BACKUP, b"a\0b", &[], &[])).is_none());
        assert!(process(&request(1, b"", b"synthetic", &[], &[])).is_none());
        let short = process(&request(1, b"1234", b"synthetic", &[], &[])).expect("short non-empty passphrase allowed");
        let recovered_short = process(&request(2, b"1234", &[], &[], &short)).expect("short passphrase recovers");
        assert_eq!(pair(&recovered_short), Some((b"synthetic".as_slice(), &[][..])));
        assert!(process(&request(2, BACKUP, b"unused", &[], &future)).is_none());
        let mut wire = request(1, BACKUP, CONTENT.as_bytes(), &[], &[]);
        for len in 0..wire.len() { assert!(process(&wire[..len]).is_none()); }
        wire.push(0);
        assert!(process(&wire).is_none());
        assert!(process(&[1, 255, 255, 255, 255]).is_none());
    }
}
