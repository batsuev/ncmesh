//! Durable state in records that the app stores. Most have the names and
//! contents of the native store's files. The app must let only one peer use
//! them at a time.
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use js_sys::{Array, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};

use crate::browser::Host;
use crate::{NodeId, PublicKey, RootSeed, SigningSeed, sys};

const SEED: &str = ".crypto_seed";

#[derive(Clone, Debug)]
pub struct SavedPeer {
    pub public_key: PublicKey,
    pub name: Option<String>,
    pub relays: Vec<SocketAddr>,
    pub tcp_relays: Vec<SocketAddr>,
    pub direct_addrs: Vec<SocketAddr>,
}

#[derive(Default)]
struct Peers {
    contacts: Vec<SavedPeer>,
    sequences: HashMap<NodeId, u64>,
    floors: HashMap<NodeId, u64>,
}

pub struct DurableStore {
    host: Host,
    peers: Mutex<Peers>,
}

fn host_error(error: JsValue) -> io::Error {
    let text = error
        .dyn_ref::<js_sys::Error>()
        .map(|e| String::from(e.message()))
        .unwrap_or_else(|| format!("{error:?}"));
    io::Error::other(format!("storage failed: {text}"))
}

fn corrupt(name: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid stored record {name}"),
    )
}

impl DurableStore {
    /// Load every record. Creates the identity on first use.
    pub async fn open(host: Host) -> io::Result<(Self, SigningSeed, PublicKey)> {
        let mut peers = Peers::default();
        let mut root = None;
        let mut names = HashMap::new();
        for entry in host.load().await.map_err(host_error)?.iter() {
            let entry: Array = entry.dyn_into().map_err(host_error)?;
            let name = entry.get(0).as_string().unwrap_or_default();
            let value = entry
                .get(1)
                .dyn_into::<Uint8Array>()
                .map_err(|_| corrupt(&name))?;
            if name == SEED {
                // Fill the wiped buffer directly. A wrong length must never
                // lead to a new identity.
                let mut seed = RootSeed([0; sys::MESH_SEED_SIZE]);
                if value.length() as usize != seed.0.len() {
                    return Err(corrupt(&name));
                }
                value.copy_to(&mut seed.0);
                root = Some(seed);
                continue;
            }
            let Some((id, kind)) = name.strip_prefix("peers/").and_then(|n| n.split_once('.'))
            else {
                continue;
            };
            let id = NodeId::from_hex(id).map_err(|_| corrupt(&name))?;
            let value = value.to_vec();
            let counter = || {
                <[u8; 8]>::try_from(value.as_slice())
                    .map(u64::from_be_bytes)
                    .map_err(|_| corrupt(&name))
            };
            match kind {
                "contact" => {
                    let public_key =
                        PublicKey::from_contact_bytes(&value).map_err(|_| corrupt(&name))?;
                    if public_key.node_id() != id {
                        return Err(corrupt(&name));
                    }
                    peers.contacts.push(SavedPeer {
                        public_key,
                        name: None,
                        relays: Vec::new(),
                        tcp_relays: Vec::new(),
                        direct_addrs: Vec::new(),
                    });
                }
                "name" => {
                    names.insert(id, String::from_utf8(value).map_err(|_| corrupt(&name))?);
                }
                "seq" => {
                    peers.sequences.insert(id, counter()?);
                }
                "floor" => {
                    peers.floors.insert(id, counter()?);
                }
                _ => {}
            }
        }
        for peer in &mut peers.contacts {
            peer.name = names.remove(&peer.public_key.node_id());
        }

        let root = match root {
            Some(root) => root,
            // Counters and pins without a seed mean that records were lost.
            None if !peers.contacts.is_empty()
                || !peers.sequences.is_empty()
                || !peers.floors.is_empty() =>
            {
                return Err(corrupt(SEED));
            }
            None => {
                let root = RootSeed::generate().map_err(|e| io::Error::other(e.to_string()))?;
                host.put(SEED, root.0.to_vec()).await.map_err(host_error)?;
                root
            }
        };
        let seed = SigningSeed::derive_from_root(&root.0);
        let public_key = seed
            .public_key()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let store = Self {
            host,
            peers: Mutex::new(peers),
        };
        Ok((store, seed, public_key))
    }

    fn peers(&self) -> MutexGuard<'_, Peers> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn put(&self, id: &NodeId, kind: &str, value: Vec<u8>) -> io::Result<()> {
        self.host
            .put(&format!("peers/{id}.{kind}"), value)
            .await
            .map_err(host_error)
    }

    pub fn load_saved_peers(&self) -> io::Result<Vec<SavedPeer>> {
        Ok(self.peers().contacts.clone())
    }

    /// A page has no use for the endpoint hints that a native peer saves.
    pub async fn save_peer_async(
        self: &Arc<Self>,
        pk: PublicKey,
        name: Option<String>,
        _relays: Vec<SocketAddr>,
        _tcp_relays: Vec<SocketAddr>,
        _direct_addrs: Vec<SocketAddr>,
    ) -> io::Result<()> {
        let id = pk.node_id();
        let contact = pk
            .contact_bytes()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.put(&id, "contact", contact.to_vec()).await?;
        if let Some(name) = name {
            let name: String = name.trim().chars().take(64).collect();
            self.put(&id, "name", name.into_bytes()).await?;
        }
        Ok(())
    }

    /// Stored before use, so a sequence number is never used twice. Handshakes
    /// are rare enough here not to need the native store's batches.
    pub async fn reserve_next_seq_async(self: &Arc<Self>, peer_id: NodeId) -> io::Result<u64> {
        let next = {
            let mut peers = self.peers();
            let last = peers.sequences.entry(peer_id).or_insert(0);
            if *last >= u64::MAX - 2 {
                return Err(io::Error::other("handshake sequence space exhausted"));
            }
            *last += 1;
            *last
        };
        self.put(&peer_id, "seq", next.to_be_bytes().to_vec())
            .await?;
        Ok(next)
    }

    pub async fn flush_leases_async(self: &Arc<Self>) -> io::Result<()> {
        Ok(())
    }

    pub fn load_floor(&self, peer_id: &NodeId) -> io::Result<u64> {
        Ok(self
            .peers()
            .floors
            .get(peer_id)
            .copied()
            .unwrap_or(1)
            .max(1))
    }

    pub async fn raise_floor_async(
        self: &Arc<Self>,
        peer_id: NodeId,
        floor: u64,
    ) -> io::Result<()> {
        if self.load_floor(&peer_id)? >= floor {
            return Ok(());
        }
        // Remember the new floor only once it is durable.
        self.put(&peer_id, "floor", floor.to_be_bytes().to_vec())
            .await?;
        let mut peers = self.peers();
        let current = peers.floors.entry(peer_id).or_insert(floor);
        *current = floor.max(*current);
        Ok(())
    }
}
