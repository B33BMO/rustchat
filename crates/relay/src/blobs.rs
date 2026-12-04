//! Encrypted file storage.
//!
//! Clients encrypt a file under a fresh key before it leaves their machine
//! (see `rustchat_core::attachment`), so everything here is ciphertext the
//! relay cannot read, under ids it generated itself. The key, name and type
//! travel only inside a sealed room message.
//!
//! Uploading needs a **ticket**: a client already authenticated on a room's
//! socket asks for one with the ciphertext size, and the relay answers with a
//! fresh blob id and a single-use bearer token. That keeps HTTP uploads behind
//! the same access-key proof as everything else without a second scheme, and
//! lets the relay make room (or refuse) before a single byte arrives.
//!
//! Downloading needs only the id — 128 random bits, unguessable — because what
//! it returns is useless without the key from the room message.
//!
//! Layout: `<data dir>/blobs/<room id hex>/<blob id>`. Files are dropped after
//! the retention period, and the oldest are evicted first when a room or the
//! whole relay passes its quota.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use base64::Engine;
use rustchat_core::attachment::{HEADER_BYTES, TAG_BYTES, is_blob_id, sealed_len};
use std::sync::Mutex;

use crate::RoomId;

/// How long a ticket stays valid before its upload must start.
const TICKET_TTL: Duration = Duration::from_secs(600);
/// Tickets outstanding per room at once.
const MAX_TICKETS_PER_ROOM: usize = 8;

pub struct Blobs {
    dir: PathBuf,
    /// Largest file, plaintext bytes.
    pub max_plain: u64,
    quota: u64,
    room_quota: u64,
    pub retention: Duration,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    files: HashMap<String, Meta>,
    tickets: HashMap<String, Ticket>,
}

#[derive(Clone, Copy)]
struct Meta {
    room: RoomId,
    size: u64,
    created: SystemTime,
}

pub struct Ticket {
    pub id: String,
    pub room: RoomId,
    pub max: u64,
    expires: Instant,
}

impl Inner {
    fn used(&self, room: Option<&RoomId>) -> u64 {
        let files = self
            .files
            .values()
            .filter(|m| room.is_none_or(|r| &m.room == r))
            .map(|m| m.size);
        let tickets = self
            .tickets
            .values()
            .filter(|t| room.is_none_or(|r| &t.room == r))
            .map(|t| t.max);
        files.chain(tickets).sum()
    }

    fn oldest(&self, room: Option<&RoomId>) -> Option<String> {
        self.files
            .iter()
            .filter(|(_, m)| room.is_none_or(|r| &m.room == r))
            .min_by_key(|(_, m)| m.created)
            .map(|(id, _)| id.clone())
    }
}

impl Blobs {
    /// Opens the store under `data_dir`, indexing whatever is already there.
    pub fn open(
        data_dir: &Path,
        max_plain: u64,
        quota: u64,
        room_quota: u64,
        retention: Duration,
    ) -> Result<Self> {
        let dir = data_dir.join("blobs");
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let mut inner = Inner::default();
        for room_dir in std::fs::read_dir(&dir)?.flatten() {
            let Some(room) = room_dir
                .file_name()
                .to_str()
                .and_then(|n| rustchat_core::parse_hex32(n).ok())
            else {
                continue;
            };
            for file in std::fs::read_dir(room_dir.path())?.flatten() {
                let name = file.file_name().to_string_lossy().to_string();
                let Ok(meta) = file.metadata() else { continue };
                if !is_blob_id(&name) {
                    // A partial upload from before a restart.
                    let _ = std::fs::remove_file(file.path());
                    continue;
                }
                inner.files.insert(
                    name,
                    Meta {
                        room,
                        size: meta.len(),
                        created: meta.modified().unwrap_or(SystemTime::now()),
                    },
                );
            }
        }
        Ok(Self {
            dir,
            max_plain,
            quota,
            room_quota,
            retention,
            inner: Mutex::new(inner),
        })
    }

    /// Largest upload accepted, in ciphertext bytes.
    pub fn max_sealed(&self) -> u64 {
        sealed_len(self.max_plain)
    }

    pub fn count(&self) -> (usize, u64) {
        let inner = self.inner.lock().unwrap();
        (
            inner.files.len(),
            inner.files.values().map(|m| m.size).sum(),
        )
    }

    fn room_dir(&self, room: &RoomId) -> PathBuf {
        self.dir.join(hex(room))
    }

    fn path(&self, room: &RoomId, id: &str) -> PathBuf {
        self.room_dir(room).join(id)
    }

    /// Grants a ticket for one upload of `size` ciphertext bytes into `room`,
    /// evicting the oldest files if that's what it takes to fit.
    pub fn ticket(&self, room: RoomId, size: u64) -> Result<(String, String, u64), String> {
        let min = (HEADER_BYTES + TAG_BYTES) as u64;
        if size < min || size > self.max_sealed() {
            return Err(format!(
                "files can be at most {} MB here",
                self.max_plain / 1_000_000
            ));
        }
        if size > self.room_quota {
            return Err("that file is bigger than this room's storage".into());
        }
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.tickets.retain(|_, t| t.expires > now);
        if inner.tickets.values().filter(|t| t.room == room).count() >= MAX_TICKETS_PER_ROOM {
            return Err("too many uploads at once; wait for one to finish".into());
        }

        // Make room: this room's own oldest files first, then the relay's.
        let mut evicted = Vec::new();
        while inner.used(Some(&room)) + size > self.room_quota {
            let Some(id) = inner.oldest(Some(&room)) else {
                break;
            };
            evicted.push((id.clone(), inner.files.remove(&id).unwrap()));
        }
        while inner.used(None) + size > self.quota {
            let Some(id) = inner.oldest(None) else { break };
            evicted.push((id.clone(), inner.files.remove(&id).unwrap()));
        }
        if inner.used(Some(&room)) + size > self.room_quota || inner.used(None) + size > self.quota
        {
            // Only outstanding tickets are left in the way.
            for (id, meta) in evicted {
                inner.files.insert(id, meta);
            }
            return Err("the relay's file storage is busy; try again shortly".into());
        }
        for (id, meta) in &evicted {
            let _ = std::fs::remove_file(self.path(&meta.room, id));
        }

        let id = random_hex(16);
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes::<32>());
        inner.tickets.insert(
            token.clone(),
            Ticket {
                id: id.clone(),
                room,
                max: size,
                expires: now + TICKET_TTL,
            },
        );
        Ok((id, token, size))
    }

    /// Spends a ticket. Single use: a second upload with it fails even if the
    /// first one did.
    pub fn redeem(&self, token: &str, id: &str) -> Option<Ticket> {
        let mut inner = self.inner.lock().unwrap();
        let ticket = inner.tickets.remove(token)?;
        (ticket.id == id && ticket.expires > Instant::now()).then_some(ticket)
    }

    /// Where an upload in progress is written, before it's complete.
    pub fn partial_path(&self, ticket: &Ticket) -> Result<PathBuf> {
        let dir = self.room_dir(&ticket.room);
        std::fs::create_dir_all(&dir)?;
        Ok(dir.join(format!(".{}.part", ticket.id)))
    }

    /// Moves a finished upload into place.
    pub fn commit(&self, ticket: &Ticket, partial: &Path, size: u64) -> Result<()> {
        std::fs::rename(partial, self.path(&ticket.room, &ticket.id))?;
        self.inner.lock().unwrap().files.insert(
            ticket.id.clone(),
            Meta {
                room: ticket.room,
                size,
                created: SystemTime::now(),
            },
        );
        Ok(())
    }

    /// The file for `id` and its size, if it exists.
    pub fn locate(&self, id: &str) -> Option<(PathBuf, u64)> {
        if !is_blob_id(id) {
            return None;
        }
        let inner = self.inner.lock().unwrap();
        let meta = inner.files.get(id)?;
        Some((self.path(&meta.room, id), meta.size))
    }

    /// Drops expired tickets and files past retention. Returns files removed.
    pub fn sweep(&self) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.tickets.retain(|_, t| t.expires > now);
        let cutoff = SystemTime::now()
            .checked_sub(self.retention)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let stale: Vec<String> = inner
            .files
            .iter()
            .filter(|(_, m)| m.created < cutoff)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &stale {
            if let Some(meta) = inner.files.remove(id) {
                let _ = std::fs::remove_file(self.path(&meta.room, id));
            }
        }
        stale.len()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::fill(&mut out);
    out
}

fn random_hex(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    rand::fill(&mut bytes[..]);
    hex(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(quota: u64, room_quota: u64) -> (Blobs, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rc-blobs-{}", random_hex(8)));
        let blobs =
            Blobs::open(&dir, 1_000_000, quota, room_quota, Duration::from_secs(60)).unwrap();
        (blobs, dir)
    }

    fn put(blobs: &Blobs, room: RoomId, size: u64) -> String {
        let (id, token, _) = blobs.ticket(room, size).unwrap();
        let ticket = blobs.redeem(&token, &id).unwrap();
        let partial = blobs.partial_path(&ticket).unwrap();
        std::fs::write(&partial, vec![0u8; size as usize]).unwrap();
        blobs.commit(&ticket, &partial, size).unwrap();
        id
    }

    #[test]
    fn tickets_are_single_use_and_bound_to_their_id() {
        let (blobs, dir) = store(10_000_000, 10_000_000);
        let (id, token, _) = blobs.ticket([1; 32], 1000).unwrap();
        assert!(blobs.redeem(&token, "0".repeat(32).as_str()).is_none());
        // The failed attempt spent it.
        assert!(blobs.redeem(&token, &id).is_none());
        let (id, token, _) = blobs.ticket([1; 32], 1000).unwrap();
        assert!(blobs.redeem(&token, &id).is_some());
        assert!(blobs.redeem(&token, &id).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refuses_oversized_files() {
        let (blobs, dir) = store(10_000_000, 10_000_000);
        assert!(blobs.ticket([1; 32], blobs.max_sealed() + 1).is_err());
        assert!(blobs.ticket([1; 32], 3).is_err());
        assert!(blobs.ticket([1; 32], blobs.max_sealed()).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_full_room_evicts_its_own_oldest_first() {
        let (blobs, dir) = store(10_000_000, 2500);
        let a = put(&blobs, [1; 32], 1000);
        std::thread::sleep(Duration::from_millis(10));
        let other = put(&blobs, [2; 32], 1000);
        std::thread::sleep(Duration::from_millis(10));
        let b = put(&blobs, [1; 32], 1000);
        let c = put(&blobs, [1; 32], 1000);
        assert!(blobs.locate(&a).is_none(), "oldest in the room went");
        assert!(blobs.locate(&b).is_some() && blobs.locate(&c).is_some());
        assert!(
            blobs.locate(&other).is_some(),
            "another room's file is untouched"
        );
        // And it's gone from disk, not just the index.
        assert!(!dir.join("blobs").join(hex(&[1; 32])).join(&a).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reindexes_after_a_restart() {
        let (blobs, dir) = store(10_000_000, 10_000_000);
        let id = put(&blobs, [1; 32], 1234);
        drop(blobs);
        let again = Blobs::open(
            &dir,
            1_000_000,
            10_000_000,
            10_000_000,
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(again.locate(&id).map(|(_, size)| size), Some(1234));
        let _ = std::fs::remove_dir_all(dir);
    }
}
