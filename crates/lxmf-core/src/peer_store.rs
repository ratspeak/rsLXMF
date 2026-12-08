//! Propagation peer state in `peers.db`, in the propagation store root.
//!
//! Python LXMF writes every peer, with its handled and unhandled transient
//! IDs, to one `peers` file at exit. This store is our own format: one row per
//! peer and one row per transient ID listing the peers that handled it and
//! the peers it is queued for, as upstream's `propagation_entries` do. A
//! commit writes only the rows that changed.

use std::collections::HashMap;

use crate::peer::LxmPeer;
use crate::types::PropagationTransientId;

/// File name inside the propagation store root.
pub const FILE_NAME: &str = "peers.db";

/// Failure of a peer-store call.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PeerStoreError {
    /// The file's `user_version` is newer than this module supports.
    #[error("peer store user_version {found} is newer than supported {supported}")]
    NewerVersion {
        /// Version found in the file.
        found: i64,
        /// Highest version this module supports.
        supported: i64,
    },
    /// The file could not be opened, configured, or given its schema.
    #[error("peer store could not be opened: {0}")]
    Open(String),
    /// A statement failed on an open store.
    #[error("peer store operation failed: {0}")]
    Operation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Membership {
    Handled,
    Unhandled,
    Absent,
}

impl Membership {
    fn of(peer: &LxmPeer, transient_id: &PropagationTransientId) -> Self {
        if peer.handled_messages.contains(transient_id) {
            Self::Handled
        } else if peer.unhandled_messages.contains(transient_id) {
            Self::Unhandled
        } else {
            Self::Absent
        }
    }
}

#[derive(Debug)]
#[cfg_attr(not(feature = "sqlite-store"), allow(dead_code))]
struct MessageUpdate {
    transient_id: PropagationTransientId,
    /// The row lists only these peers; otherwise they are merged into it.
    replace: bool,
    peers: Vec<([u8; 16], Membership)>,
}

/// Changes for one [`PeerStore::commit`], taken from live peers by their
/// owner and committed elsewhere, such as on a blocking worker.
#[derive(Debug, Default)]
pub struct PeerStoreBatch {
    removed: Vec<[u8; 16]>,
    records: HashMap<[u8; 16], Vec<u8>>,
    messages: Vec<MessageUpdate>,
    saved_at: Option<f64>,
}

impl PeerStoreBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.removed.is_empty() && self.records.is_empty() && self.messages.is_empty()
    }

    /// The batch adds or rewrites something beyond removing peers.
    #[cfg_attr(not(feature = "sqlite-store"), allow(dead_code))]
    pub(crate) fn writes(&self) -> bool {
        !self.records.is_empty() || !self.messages.is_empty() || self.saved_at.is_some()
    }

    /// Write `peer`'s record, keeping its message rows.
    pub fn put_peer(&mut self, peer: &LxmPeer) {
        self.records
            .insert(peer.destination_hash, peer.to_record_bytes());
    }

    /// Delete a peer and its place in every message row. Applied before the
    /// batch's other changes, so a peer removed and added again starts empty.
    pub fn remove_peer(&mut self, peer_hash: [u8; 16]) {
        self.records.remove(&peer_hash);
        self.removed.push(peer_hash);
    }

    /// Replace `peer` and every message row naming it with its current state.
    pub fn replace_peer(&mut self, peer: &LxmPeer) {
        self.remove_peer(peer.destination_hash);
        self.put_peer(peer);
        for transient_id in peer
            .handled_messages
            .iter()
            .chain(peer.unhandled_messages.iter())
        {
            self.messages.push(MessageUpdate {
                transient_id: *transient_id,
                replace: false,
                peers: vec![(peer.destination_hash, Membership::of(peer, transient_id))],
            });
        }
    }

    /// Replace each of `peers` and its place in every message row, one merged
    /// update per message however many of them name it.
    pub fn import_peers(&mut self, peers: &[LxmPeer]) {
        let mut rows: HashMap<PropagationTransientId, Vec<([u8; 16], Membership)>> = HashMap::new();
        for peer in peers {
            self.remove_peer(peer.destination_hash);
            self.put_peer(peer);
            for transient_id in peer
                .handled_messages
                .iter()
                .chain(peer.unhandled_messages.iter())
            {
                rows.entry(*transient_id)
                    .or_default()
                    .push((peer.destination_hash, Membership::of(peer, transient_id)));
            }
        }
        self.messages
            .extend(rows.into_iter().map(|(transient_id, peers)| MessageUpdate {
                transient_id,
                replace: false,
                peers,
            }));
    }

    /// Rewrite the row of `transient_id` from `peers`, the complete set of
    /// current peers. Peers listed in it are written too.
    pub fn put_message<'a>(
        &mut self,
        transient_id: PropagationTransientId,
        peers: impl IntoIterator<Item = &'a LxmPeer>,
    ) {
        let mut members = Vec::new();
        for peer in peers {
            let membership = Membership::of(peer, &transient_id);
            if membership != Membership::Absent {
                if !self.records.contains_key(&peer.destination_hash) {
                    self.put_peer(peer);
                }
                members.push((peer.destination_hash, membership));
            }
        }
        self.messages.push(MessageUpdate {
            transient_id,
            replace: true,
            peers: members,
        });
    }

    /// Delete the row of `transient_id`.
    pub fn remove_message(&mut self, transient_id: PropagationTransientId) {
        self.messages.push(MessageUpdate {
            transient_id,
            replace: true,
            peers: Vec::new(),
        });
    }

    /// The batch, together with earlier commits, makes the store match the
    /// peers as they stood at `saved_at`. Loading queues store entries newer
    /// than this again.
    pub fn complete_at(&mut self, saved_at: f64) {
        self.saved_at = Some(saved_at);
    }
}

/// Peers read from the store.
#[cfg(feature = "sqlite-store")]
#[derive(Debug, Default)]
pub(crate) struct LoadedPeers {
    pub peers: Vec<LxmPeer>,
    pub transient_ids: Vec<PropagationTransientId>,
    pub saved_at: Option<f64>,
}

#[cfg(feature = "sqlite-store")]
pub use sqlite::PeerStore;

#[cfg(feature = "sqlite-store")]
mod sqlite {
    use super::*;
    use rusqlite::{Connection, OptionalExtension, params};
    use std::collections::HashSet;
    use std::path::Path;

    const USER_VERSION: i64 = 1;

    const PRAGMAS: &str = "
PRAGMA auto_vacuum=INCREMENTAL;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA journal_size_limit=8388608;
PRAGMA busy_timeout=1500;";

    const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value REAL NOT NULL);
CREATE TABLE IF NOT EXISTS peers (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    destination_hash BLOB NOT NULL UNIQUE,
    record           BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    transient_id BLOB PRIMARY KEY,
    handled      BLOB NOT NULL,
    unhandled    BLOB NOT NULL) WITHOUT ROWID;";

    /// Free pages returned to the file system per commit.
    const VACUUM_PAGES: u32 = 256;

    fn op(error: rusqlite::Error) -> PeerStoreError {
        PeerStoreError::Operation(error.to_string())
    }

    fn decode_ids(blob: &[u8]) -> impl Iterator<Item = i64> + '_ {
        blob.chunks_exact(4)
            .map(|chunk| i64::from(u32::from_le_bytes(chunk.try_into().unwrap_or_default())))
    }

    fn encode_ids(ids: &HashSet<i64>) -> Vec<u8> {
        let mut sorted = ids
            .iter()
            .filter_map(|id| u32::try_from(*id).ok())
            .collect::<Vec<_>>();
        sorted.sort_unstable();
        sorted.iter().flat_map(|id| id.to_le_bytes()).collect()
    }

    /// An open `peers.db`.
    pub struct PeerStore {
        conn: Connection,
    }

    impl std::fmt::Debug for PeerStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PeerStore").finish_non_exhaustive()
        }
    }

    impl PeerStore {
        /// Open or create `dir/peers.db`. A file with a newer `user_version`
        /// is refused unchanged.
        pub fn open(dir: &Path) -> Result<Self, PeerStoreError> {
            let open = |e: rusqlite::Error| PeerStoreError::Open(e.to_string());
            let conn = Connection::open(dir.join(FILE_NAME)).map_err(open)?;
            let found: i64 = conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(open)?;
            if found > USER_VERSION {
                return Err(PeerStoreError::NewerVersion {
                    found,
                    supported: USER_VERSION,
                });
            }
            conn.execute_batch(PRAGMAS).map_err(open)?;
            if found == USER_VERSION {
                return Ok(Self { conn });
            }
            let migrate = || -> rusqlite::Result<()> {
                conn.execute_batch("BEGIN")?;
                conn.execute_batch(SCHEMA)?;
                conn.execute_batch(&format!("PRAGMA user_version = {USER_VERSION}"))?;
                conn.execute_batch("COMMIT")
            };
            if let Err(error) = migrate() {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(PeerStoreError::Open(error.to_string()));
            }
            Ok(Self { conn })
        }

        /// Apply `batch` in one transaction.
        pub fn commit(&mut self, batch: PeerStoreBatch) -> Result<(), PeerStoreError> {
            if batch.is_empty() && batch.saved_at.is_none() {
                return Ok(());
            }
            let tx = self.conn.transaction().map_err(op)?;
            for peer_hash in &batch.removed {
                tx.execute(
                    "DELETE FROM peers WHERE destination_hash = ?1",
                    params![peer_hash.as_slice()],
                )
                .map_err(op)?;
            }
            {
                let mut put = tx
                    .prepare_cached(
                        "INSERT INTO peers (destination_hash, record) VALUES (?1, ?2)
                         ON CONFLICT(destination_hash) DO UPDATE SET record = excluded.record",
                    )
                    .map_err(op)?;
                for (peer_hash, record) in &batch.records {
                    put.execute(params![peer_hash.as_slice(), record])
                        .map_err(op)?;
                }
            }
            let mut ids = HashMap::new();
            {
                let mut select = tx
                    .prepare_cached("SELECT id, destination_hash FROM peers")
                    .map_err(op)?;
                let rows = select
                    .query_map([], |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })
                    .map_err(op)?;
                for row in rows {
                    let (id, hash) = row.map_err(op)?;
                    if let Ok(hash) = <[u8; 16]>::try_from(hash) {
                        ids.insert(hash, id);
                    }
                }
            }
            let live = ids.values().copied().collect::<HashSet<_>>();
            {
                let mut read = tx
                    .prepare_cached(
                        "SELECT handled, unhandled FROM messages WHERE transient_id = ?1",
                    )
                    .map_err(op)?;
                let mut write = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO messages (transient_id, handled, unhandled)
                         VALUES (?1, ?2, ?3)",
                    )
                    .map_err(op)?;
                let mut delete = tx
                    .prepare_cached("DELETE FROM messages WHERE transient_id = ?1")
                    .map_err(op)?;
                for update in batch.messages {
                    let (mut handled, mut unhandled) = (HashSet::new(), HashSet::new());
                    if !update.replace
                        && let Some((stored_handled, stored_unhandled)) = read
                            .query_row(params![update.transient_id.as_slice()], |row| {
                                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                            })
                            .optional()
                            .map_err(op)?
                    {
                        handled.extend(decode_ids(&stored_handled));
                        unhandled.extend(decode_ids(&stored_unhandled));
                    }
                    for (peer_hash, membership) in &update.peers {
                        let Some(id) = ids.get(peer_hash).copied() else {
                            continue;
                        };
                        handled.remove(&id);
                        unhandled.remove(&id);
                        match membership {
                            Membership::Handled => handled.insert(id),
                            Membership::Unhandled => unhandled.insert(id),
                            Membership::Absent => false,
                        };
                    }
                    handled.retain(|id| live.contains(id));
                    unhandled.retain(|id| live.contains(id));
                    if handled.is_empty() && unhandled.is_empty() {
                        delete
                            .execute(params![update.transient_id.as_slice()])
                            .map_err(op)?;
                    } else {
                        write
                            .execute(params![
                                update.transient_id.as_slice(),
                                encode_ids(&handled),
                                encode_ids(&unhandled)
                            ])
                            .map_err(op)?;
                    }
                }
            }
            if let Some(saved_at) = batch.saved_at {
                tx.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('saved_at', ?1)",
                    params![saved_at],
                )
                .map_err(op)?;
            }
            tx.commit().map_err(op)?;
            let _ = self
                .conn
                .execute_batch(&format!("PRAGMA incremental_vacuum({VACUUM_PAGES})"));
            Ok(())
        }

        /// Every stored peer with its message sets, as stored.
        pub fn peers(&self) -> Result<Vec<LxmPeer>, PeerStoreError> {
            self.load().map(|loaded| loaded.peers)
        }

        /// Every stored peer with its message sets. A record that does not
        /// decode is skipped, and its message entries with it.
        pub(crate) fn load(&self) -> Result<LoadedPeers, PeerStoreError> {
            let mut loaded = LoadedPeers::default();
            let mut index = HashMap::new();
            let mut select = self
                .conn
                .prepare("SELECT id, record FROM peers")
                .map_err(op)?;
            let rows = select
                .query_map([], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(op)?;
            for row in rows {
                let (id, record) = row.map_err(op)?;
                if let Some(stored) = LxmPeer::decode_stored(&record) {
                    index.insert(id, loaded.peers.len());
                    loaded.peers.push(stored.0);
                }
            }
            let mut select = self
                .conn
                .prepare("SELECT transient_id, handled, unhandled FROM messages")
                .map_err(op)?;
            let rows = select
                .query_map([], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(op)?;
            for row in rows {
                let (transient_id, handled, unhandled) = row.map_err(op)?;
                let Ok(transient_id) = PropagationTransientId::try_from(transient_id) else {
                    continue;
                };
                loaded.transient_ids.push(transient_id);
                for id in decode_ids(&handled) {
                    if let Some(peer) = index.get(&id).map(|i| &mut loaded.peers[*i]) {
                        peer.add_handled_message(&transient_id);
                    }
                }
                for id in decode_ids(&unhandled) {
                    if let Some(peer) = index.get(&id).map(|i| &mut loaded.peers[*i]) {
                        peer.add_unhandled_message(&transient_id);
                    }
                }
            }
            loaded.saved_at = self
                .conn
                .query_row("SELECT value FROM meta WHERE key = 'saved_at'", [], |row| {
                    row.get::<_, f64>(0)
                })
                .optional()
                .map_err(op)?
                .filter(|value| value.is_finite());
            Ok(loaded)
        }
    }
}

#[cfg(all(test, feature = "sqlite-store"))]
mod tests {
    use super::*;

    fn peer(byte: u8, handled: &[u8], unhandled: &[u8]) -> LxmPeer {
        let mut peer = LxmPeer::new([byte; 16]);
        for id in handled {
            peer.add_handled_message(&[*id; 32]);
        }
        for id in unhandled {
            peer.add_unhandled_message(&[*id; 32]);
        }
        peer
    }

    fn sets(peer: &LxmPeer) -> (Vec<u8>, Vec<u8>) {
        let mut handled = peer
            .handled_messages
            .iter()
            .map(|id| id[0])
            .collect::<Vec<_>>();
        let mut unhandled = peer
            .unhandled_messages
            .iter()
            .map(|id| id[0])
            .collect::<Vec<_>>();
        handled.sort();
        unhandled.sort();
        (handled, unhandled)
    }

    fn by_hash(loaded: &LoadedPeers, byte: u8) -> &LxmPeer {
        loaded
            .peers
            .iter()
            .find(|peer| peer.destination_hash == [byte; 16])
            .unwrap()
    }

    fn commit_all(store: &mut PeerStore, peers: &[LxmPeer], ids: &[u8]) {
        let mut batch = PeerStoreBatch::new();
        for id in ids {
            batch.put_message([*id; 32], peers.iter());
        }
        batch.complete_at(1000.0);
        store.commit(batch).unwrap();
    }

    #[test]
    fn peers_and_message_rows_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PeerStore::open(dir.path()).unwrap();
        let peers = [peer(1, &[10, 11], &[12]), peer(2, &[12], &[10, 13])];
        commit_all(&mut store, &peers, &[10, 11, 12, 13]);

        let loaded = PeerStore::open(dir.path()).unwrap().load().unwrap();
        assert_eq!(loaded.peers.len(), 2);
        assert_eq!(sets(by_hash(&loaded, 1)), (vec![10, 11], vec![12]));
        assert_eq!(sets(by_hash(&loaded, 2)), (vec![12], vec![10, 13]));
        assert_eq!(loaded.saved_at, Some(1000.0));
        assert_eq!(loaded.transient_ids.len(), 4);
    }

    #[test]
    fn a_message_row_is_rewritten_from_the_current_peers() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PeerStore::open(dir.path()).unwrap();
        let mut peers = [peer(1, &[], &[10]), peer(2, &[], &[10])];
        commit_all(&mut store, &peers, &[10]);

        peers[0].add_handled_message(&[10; 32]);
        peers[1].remove_unhandled_message(&[10; 32]);
        commit_all(&mut store, &peers, &[10]);
        let loaded = store.load().unwrap();
        assert_eq!(sets(by_hash(&loaded, 1)), (vec![10], vec![]));
        assert_eq!(sets(by_hash(&loaded, 2)), (vec![], vec![]));

        peers[0].handled_messages.clear();
        commit_all(&mut store, &peers, &[10]);
        assert!(
            store.load().unwrap().transient_ids.is_empty(),
            "an empty row is deleted"
        );
    }

    #[test]
    fn a_removed_peer_returns_empty() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PeerStore::open(dir.path()).unwrap();
        let peers = [peer(1, &[10], &[11]), peer(2, &[10], &[])];
        commit_all(&mut store, &peers, &[10, 11]);

        let mut batch = PeerStoreBatch::new();
        batch.remove_peer([1; 16]);
        batch.put_peer(&LxmPeer::new([1; 16]));
        store.commit(batch).unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(sets(by_hash(&loaded, 1)), (vec![], vec![]));
        assert_eq!(sets(by_hash(&loaded, 2)), (vec![10], vec![]));
    }

    #[test]
    fn replacing_one_peer_keeps_the_others_in_shared_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PeerStore::open(dir.path()).unwrap();
        let peers = [peer(1, &[10], &[]), peer(2, &[], &[10])];
        commit_all(&mut store, &peers, &[10]);

        let mut batch = PeerStoreBatch::new();
        batch.replace_peer(&peer(1, &[11], &[]));
        store.commit(batch).unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(sets(by_hash(&loaded, 1)), (vec![11], vec![]));
        assert_eq!(sets(by_hash(&loaded, 2)), (vec![], vec![10]));
    }

    #[test]
    fn a_newer_store_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        drop(PeerStore::open(dir.path()).unwrap());
        let conn = rusqlite::Connection::open(dir.path().join(FILE_NAME)).unwrap();
        conn.execute_batch("PRAGMA user_version = 2").unwrap();
        drop(conn);
        assert!(matches!(
            PeerStore::open(dir.path()),
            Err(PeerStoreError::NewerVersion {
                found: 2,
                supported: 1
            })
        ));
    }
}
