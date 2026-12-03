//! Encrypted file attachments.
//!
//! A file never travels through a room's message stream. The sender picks a
//! fresh random **file key**, encrypts the file under it, and uploads the
//! ciphertext to the relay's blob store, which hands back an opaque id. Then a
//! normal chat message goes out carrying a [`FileRef`] — the id, the file key,
//! the name and type — sealed under the room key like everything else. So the
//! relay stores a blob it cannot read, and cannot tell which room's message
//! points at it.
//!
//! ## Blob format
//!
//! ```text
//! "RCB1" || prefix[19] || chunk_0 || chunk_1 || ... || chunk_n
//! ```
//!
//! Each chunk is up to [`CHUNK_BYTES`] of plaintext sealed with
//! XChaCha20-Poly1305 under the file key, with nonce
//! `prefix || index (u32 BE) || last (0 or 1)`. That is the STREAM
//! construction (as in `age`): chunks can't be reordered, because the index is
//! in the nonce, and the file can't be truncated at a chunk boundary, because
//! only the real final chunk was sealed with `last = 1`. Chunking also lets a
//! browser encrypt 50 MB without holding two full copies at once.
//!
//! ## Binding a file to its message
//!
//! Signatures cover a payload's user, body and timestamp — not the extra
//! `att` field, which older clients don't know about. Left at that, any room
//! member could lift someone's signed message and staple a different file to
//! it. So a [`FileRef`] carries its own signature, `asig`, made by the same
//! key over the message *and* the file reference together. A reference that
//! doesn't verify is shown as unverified and never loaded automatically.

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
use serde::{Deserialize, Serialize};

use crate::identity::{Identity, PUBLIC_BYTES, SIGNATURE_BYTES};
use crate::proto::Payload;

/// Plaintext bytes per chunk.
pub const CHUNK_BYTES: usize = 64 * 1024;
/// Poly1305 tag per chunk.
pub const TAG_BYTES: usize = 16;
const MAGIC: &[u8; 4] = b"RCB1";
const PREFIX_BYTES: usize = 19;
/// Magic plus nonce prefix, at the start of every blob.
pub const HEADER_BYTES: usize = MAGIC.len() + PREFIX_BYTES;
const AAD: &[u8] = b"rustchat-blob-v1";
const ATT_CONTEXT: &[u8] = b"rustchat v3 attachment\0";

/// Longest file name carried in a reference, in characters.
pub const MAX_NAME_CHARS: usize = 120;
const MAX_MIME_BYTES: usize = 100;

/// Ciphertext size of a blob holding `plain` bytes.
///
/// An empty file is still one (empty, final) chunk, so there is always a tag
/// to prove the file really ended there.
pub fn sealed_len(plain: u64) -> u64 {
    let chunks = plain.div_ceil(CHUNK_BYTES as u64).max(1);
    HEADER_BYTES as u64 + plain + chunks * TAG_BYTES as u64
}

/// A fresh blob header: the magic and a random nonce prefix.
pub fn new_header() -> [u8; HEADER_BYTES] {
    let mut header = [0u8; HEADER_BYTES];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    rand::fill(&mut header[MAGIC.len()..]);
    header
}

/// A fresh random file key.
pub fn new_file_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::fill(&mut key);
    key
}

fn nonce(header: &[u8], index: u32, last: bool) -> Result<[u8; 24]> {
    if header.len() != HEADER_BYTES || &header[..MAGIC.len()] != MAGIC {
        bail!("not a rustchat blob");
    }
    let mut nonce = [0u8; 24];
    nonce[..PREFIX_BYTES].copy_from_slice(&header[MAGIC.len()..]);
    nonce[PREFIX_BYTES..PREFIX_BYTES + 4].copy_from_slice(&index.to_be_bytes());
    nonce[23] = last as u8;
    Ok(nonce)
}

/// Seals chunk `index` of a blob. Every chunk but the last must be exactly
/// [`CHUNK_BYTES`] long.
pub fn seal_chunk(
    key: &[u8; 32],
    header: &[u8],
    index: u32,
    last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() > CHUNK_BYTES || (!last && plaintext.len() != CHUNK_BYTES) {
        bail!("chunk {index} is the wrong size");
    }
    let nonce = nonce(header, index, last)?;
    XChaCha20Poly1305::new(key.into())
        .encrypt(
            (&nonce).into(),
            AeadPayload {
                msg: plaintext,
                aad: AAD,
            },
        )
        .map_err(|_| anyhow!("encryption failed"))
}

/// Opens chunk `index` of a blob.
pub fn open_chunk(
    key: &[u8; 32],
    header: &[u8],
    index: u32,
    last: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = nonce(header, index, last)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            (&nonce).into(),
            AeadPayload {
                msg: ciphertext,
                aad: AAD,
            },
        )
        .map_err(|_| anyhow!("file is corrupt or was tampered with"))
}

/// Encrypts a whole file in one go.
pub fn seal_blob(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    let header = new_header();
    let mut out = Vec::with_capacity(sealed_len(data.len() as u64) as usize);
    out.extend_from_slice(&header);
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(CHUNK_BYTES).collect()
    };
    let n = chunks.len();
    for (i, chunk) in chunks.into_iter().enumerate() {
        out.extend(seal_chunk(key, &header, i as u32, i + 1 == n, chunk)?);
    }
    Ok(out)
}

/// Decrypts a whole blob, rejecting anything reordered, truncated or extended.
pub fn open_blob(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < HEADER_BYTES + TAG_BYTES {
        bail!("file is truncated");
    }
    let (header, body) = blob.split_at(HEADER_BYTES);
    let sealed = CHUNK_BYTES + TAG_BYTES;
    let n = body.len().div_ceil(sealed).max(1);
    let mut out = Vec::with_capacity(body.len());
    for (i, chunk) in body.chunks(sealed).enumerate() {
        out.extend(open_chunk(key, header, i as u32, i + 1 == n, chunk)?);
    }
    Ok(out)
}

/// BLAKE3 of a blob's ciphertext, hex. Pins the exact bytes a reference
/// points at, so a relay can't swap in a different blob (even one sealed
/// under the same key) without the mismatch being caught before decryption.
pub fn blob_hash(ciphertext: &[u8]) -> String {
    blake3::hash(ciphertext).to_hex().to_string()
}

/// A preview of a file (an image thumbnail), stored as its own blob under the
/// same file key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThumbRef {
    pub id: String,
    pub h: String,
    pub mime: String,
    pub size: u64,
}

/// Everything needed to fetch and open one file. Travels inside a sealed
/// payload as `att`, so the relay never sees any of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    pub v: u8,
    /// Blob id on the relay.
    pub id: String,
    /// File key, base64.
    pub k: String,
    pub name: String,
    pub mime: String,
    /// Plaintext size in bytes.
    pub size: u64,
    /// BLAKE3 of the ciphertext, hex.
    pub h: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub w: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ht: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumb: Option<ThumbRef>,
    /// Signature binding this reference to its message, base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asig: Option<String>,
}

impl FileRef {
    /// The file key, if it is well-formed.
    pub fn key(&self) -> Result<[u8; 32]> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.k)
            .ok()
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| anyhow!("bad file key"))
    }

    /// One line for clients that can't show files, e.g. `📎 photo.jpg (2.3 MB)`.
    pub fn describe(&self) -> String {
        format!("📎 {} ({})", self.name, human_size(self.size))
    }

    /// The exact bytes `asig` covers: the message's own signing bytes, then
    /// every field of the reference, length-prefixed so no two references
    /// encode alike.
    fn signing_bytes(&self, room_id: &[u8; 32], payload: &Payload) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(ATT_CONTEXT);
        let msg = crate::identity::signing_bytes(room_id, payload);
        out.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        out.extend_from_slice(&msg);
        out.push(self.v);
        let field = |out: &mut Vec<u8>, bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        };
        for s in [&self.id, &self.k, &self.name, &self.mime, &self.h] {
            field(&mut out, s.as_bytes());
        }
        out.extend_from_slice(&self.size.to_le_bytes());
        for dim in [self.w, self.ht] {
            match dim {
                Some(d) => {
                    out.push(1);
                    out.extend_from_slice(&d.to_le_bytes());
                }
                None => out.push(0),
            }
        }
        match &self.thumb {
            Some(t) => {
                out.push(1);
                for s in [&t.id, &t.h, &t.mime] {
                    field(&mut out, s.as_bytes());
                }
                out.extend_from_slice(&t.size.to_le_bytes());
            }
            None => out.push(0),
        }
        out
    }

    /// Signs this reference to `payload` with `identity`, filling in `asig`.
    pub fn sign(&mut self, identity: &Identity, room_id: &[u8; 32], payload: &Payload) {
        self.asig = None;
        let sig = identity.sign_raw(&self.signing_bytes(room_id, payload));
        self.asig = Some(base64::engine::general_purpose::STANDARD.encode(sig));
    }

    /// Whether `asig` was made by `pk` over this reference and `payload`.
    pub fn verify(&self, room_id: &[u8; 32], payload: &Payload, pk: &[u8; PUBLIC_BYTES]) -> bool {
        let Some(asig) = &self.asig else {
            return false;
        };
        let Some(sig) = base64::engine::general_purpose::STANDARD
            .decode(asig)
            .ok()
            .and_then(|s| <[u8; SIGNATURE_BYTES]>::try_from(s).ok())
        else {
            return false;
        };
        crate::identity::verify_raw(pk, &self.signing_bytes(room_id, payload), &sig)
    }

    /// Whether the reference is shaped sensibly: an id, a key, a hash and a
    /// sane name and type. Run before trusting any field for display.
    pub fn well_formed(&self) -> bool {
        self.v == 1
            && is_blob_id(&self.id)
            && self.key().is_ok()
            && is_hex(&self.h, 64)
            && self.name == sanitize_name(&self.name)
            && self.mime == sanitize_mime(&self.mime)
            && self.thumb.as_ref().is_none_or(|t| {
                is_blob_id(&t.id) && is_hex(&t.h, 64) && t.mime == sanitize_mime(&t.mime)
            })
    }
}

/// Blob ids are 16 random bytes, hex.
pub fn is_blob_id(s: &str) -> bool {
    is_hex(s, 32)
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// A file name safe to show and to save under: no path, no control or
/// direction-changing characters, no leading dots, bounded length.
pub fn sanitize_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{200b}')
        })
        .take(MAX_NAME_CHARS)
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

/// A MIME type in the plain `type/subtype` form, or `application/octet-stream`.
pub fn sanitize_mime(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let ok = lower.len() <= MAX_MIME_BYTES
        && lower.split_once('/').is_some_and(|(a, b)| {
            let part = |p: &str| {
                !p.is_empty()
                    && p.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-'))
            };
            part(a) && part(b)
        });
    if ok {
        lower
    } else {
        "application/octet-stream".to_string()
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1000.0 && unit < UNITS.len() - 1 {
        size /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blobs_roundtrip_at_every_boundary() {
        let key = new_file_key();
        for len in [
            0,
            1,
            CHUNK_BYTES - 1,
            CHUNK_BYTES,
            CHUNK_BYTES + 1,
            3 * CHUNK_BYTES,
        ] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let sealed = seal_blob(&key, &data).unwrap();
            assert_eq!(sealed.len() as u64, sealed_len(len as u64), "len {len}");
            assert_eq!(open_blob(&key, &sealed).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn rejects_truncation_reordering_and_the_wrong_key() {
        let key = new_file_key();
        let data = vec![7u8; 2 * CHUNK_BYTES + 10];
        let sealed = seal_blob(&key, &data).unwrap();
        let sealed_chunk = CHUNK_BYTES + TAG_BYTES;

        // Cut at a chunk boundary: the new last chunk was never sealed as last.
        let cut = &sealed[..HEADER_BYTES + 2 * sealed_chunk];
        assert!(open_blob(&key, cut).is_err());

        // Swap the first two chunks.
        let mut swapped = sealed[..HEADER_BYTES].to_vec();
        swapped.extend_from_slice(
            &sealed[HEADER_BYTES + sealed_chunk..HEADER_BYTES + 2 * sealed_chunk],
        );
        swapped.extend_from_slice(&sealed[HEADER_BYTES..HEADER_BYTES + sealed_chunk]);
        swapped.extend_from_slice(&sealed[HEADER_BYTES + 2 * sealed_chunk..]);
        assert!(open_blob(&key, &swapped).is_err());

        assert!(open_blob(&new_file_key(), &sealed).is_err());
    }

    fn sample(identity: &Identity, room: &[u8; 32]) -> (Payload, FileRef) {
        let payload = Payload::Msg {
            user: "bmo".into(),
            body: "📎 cat.jpg (1.2 MB)".into(),
            ts: 42,
        };
        let mut file = FileRef {
            v: 1,
            id: "0123456789abcdef0123456789abcdef".into(),
            k: base64::engine::general_purpose::STANDARD.encode(new_file_key()),
            name: "cat.jpg".into(),
            mime: "image/jpeg".into(),
            size: 1_200_000,
            h: "ab".repeat(32),
            w: Some(800),
            ht: Some(600),
            thumb: None,
            asig: None,
        };
        file.sign(identity, room, &payload);
        (payload, file)
    }

    #[test]
    fn attachment_signatures_bind_file_and_message() {
        let me = Identity::generate();
        let room = [3u8; 32];
        let (payload, file) = sample(&me, &room);
        assert!(file.well_formed());
        assert!(file.verify(&room, &payload, &me.public()));

        // Another key, another room, or another message: all fail.
        assert!(!file.verify(&room, &payload, &Identity::generate().public()));
        assert!(!file.verify(&[4u8; 32], &payload, &me.public()));
        let other = Payload::Msg {
            user: "bmo".into(),
            body: "something else".into(),
            ts: 42,
        };
        assert!(!file.verify(&room, &other, &me.public()));

        // Swapping the file under the message fails.
        let mut swapped = file.clone();
        swapped.id = "fedcba9876543210fedcba9876543210".into();
        assert!(!swapped.verify(&room, &payload, &me.public()));
    }

    #[test]
    fn names_and_types_are_sanitized() {
        assert_eq!(sanitize_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_name("C:\\x\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_name(".bashrc"), "bashrc");
        assert_eq!(sanitize_name("gnp\u{202e}.exe"), "gnp.exe");
        assert_eq!(sanitize_name(""), "file");
        assert_eq!(sanitize_mime("Image/PNG"), "image/png");
        assert_eq!(
            sanitize_mime("text/html; charset=utf-8"),
            "application/octet-stream"
        );
        assert_eq!(sanitize_mime("nonsense"), "application/octet-stream");
    }

    #[test]
    fn signed_messages_carry_attachments_old_clients_can_ignore() {
        let me = Identity::generate();
        let room = [3u8; 32];
        let (payload, file) = sample(&me, &room);
        let signed = crate::Signed {
            sig: Some(me.sign(&room, &payload)),
            payload,
            att: Some(file),
        };
        let json = serde_json::to_string(&signed).unwrap();
        // An older client reads it as a plain payload and still sees the text.
        let old: Payload = serde_json::from_str(&json).unwrap();
        assert!(matches!(old, Payload::Msg { ref body, .. } if body.starts_with("📎")));
        let back: crate::Signed = serde_json::from_str(&json).unwrap();
        let crate::Signer::Valid(pk) = back.verify(&room) else {
            panic!("message signature should verify")
        };
        assert!(back.att.unwrap().verify(&room, &back.payload, &pk));
    }
}
