use std::mem::MaybeUninit;

use crate::{CHUNK_CAP, DATA_HEADER_SIZE, MeshError, sys};

pub const MAX_MESSAGE_SIZE: usize = 8192;
pub const MAX_MESSAGE_CHUNKS: usize = 8;
pub const REASSEMBLY_TTL_MS: u64 = 3_000;
pub const DEFAULT_REASSEMBLY_SLOTS: usize = 16;

/// Borrow metadata from a checked protobuf record.
pub fn record_wire_meta(datagram: &[u8]) -> Result<([u8; sys::MESH_SID_SIZE], u64), MeshError> {
    let mut sid = [0; sys::MESH_SID_SIZE];
    let mut number = 0;
    let len = u32::try_from(datagram.len()).map_err(|_| MeshError::Rejected)?;
    let rc =
        unsafe { sys::mesh_record_meta(datagram.as_ptr(), len, sid.as_mut_ptr(), &mut number) };
    if rc != sys::MESH_OK {
        return Err(MeshError::Rejected);
    }
    Ok((sid, number))
}

/// Encodes chunk `index` of a `1..=8192`-byte message starting at record number `base`
/// into `out` as a protobuf Chunk, returning the total framed plaintext length.
pub fn encode_message_chunk(
    base: u64,
    message: &[u8],
    index: usize,
    out: &mut [u8; DATA_HEADER_SIZE + CHUNK_CAP],
) -> Result<usize, MeshError> {
    if message.is_empty() || message.len() > MAX_MESSAGE_SIZE {
        return Err(MeshError::InvalidArgument(
            "message length must be in 1..=8192 bytes",
        ));
    }
    let idx_u32 = u32::try_from(index).map_err(|_| MeshError::Rejected)?;
    let n = unsafe {
        sys::mesh_data_encode(
            out.as_mut_ptr(),
            base,
            message.as_ptr(),
            message.len() as u32,
            idx_u32,
            sys::MESH_SESSION_RECORDS,
        )
    };
    if n == 0 {
        return Err(MeshError::Rejected);
    }
    Ok(n as usize)
}

#[derive(Clone)]
struct PartialMessage {
    active: bool,
    sid: [u8; sys::MESH_SID_SIZE],
    base: u64,
    total: u16,
    count: u8,
    have_mask: u8,
    deadline_ms: u64,
    data: [u8; MAX_MESSAGE_SIZE],
}

impl Default for PartialMessage {
    fn default() -> Self {
        Self {
            active: false,
            sid: [0u8; sys::MESH_SID_SIZE],
            base: 0,
            total: 0,
            count: 0,
            have_mask: 0,
            deadline_ms: 0,
            data: [0u8; MAX_MESSAGE_SIZE],
        }
    }
}

/// Bounded, non-evicting multi-chunk `DATA` message reassembler (`1..=8192` bytes, up to 8 chunks).
pub struct MessageReassembler {
    slots: Vec<PartialMessage>,
}

impl MessageReassembler {
    pub fn new(slot_count: usize) -> Self {
        let cap = slot_count.max(1);
        Self {
            slots: vec![PartialMessage::default(); cap],
        }
    }

    pub fn clear(&mut self) {
        for s in &mut self.slots {
            unsafe {
                sys::mesh_crypto_wipe(s.data.as_mut_ptr(), MAX_MESSAGE_SIZE as u32);
            }
            s.active = false;
            s.have_mask = 0;
        }
    }

    /// Feeds one authenticated `DATA` record plaintext (`pt`) together with its outer
    /// `(sid, packet_number)`. Returns `Ok(Some(msg))` when a complete `1..=8192`-byte
    /// application message is ready.
    pub fn push_chunk(
        &mut self,
        sid: &[u8; sys::MESH_SID_SIZE],
        packet_number: u64,
        pt: &[u8],
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, MeshError> {
        if pt.is_empty() || pt.len() > DATA_HEADER_SIZE + CHUNK_CAP {
            return Err(MeshError::Rejected);
        }
        let mut meta = MaybeUninit::<sys::mesh_data>::zeroed();
        let rc = unsafe {
            sys::mesh_data_decode(
                pt.as_ptr(),
                pt.len() as u32,
                packet_number,
                sys::MESH_SESSION_RECORDS,
                MAX_MESSAGE_SIZE as u32,
                meta.as_mut_ptr(),
            )
        };
        if rc != sys::MESH_OK {
            return Err(MeshError::Rejected);
        }
        let meta = unsafe { meta.assume_init() };
        let start = usize::from(meta.payload_offset);
        let payload = &pt[start..start + usize::from(meta.payload_len)];

        // Fast path: single-chunk message needs no reassembly buffer.
        if meta.count == 1 {
            return Ok(Some(payload.to_vec()));
        }

        // Expire stale partial messages and look for an existing (sid, base) slot or free slot.
        let mut free_idx = None;
        let mut match_idx = None;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.active && now_ms >= slot.deadline_ms {
                unsafe {
                    sys::mesh_crypto_wipe(slot.data.as_mut_ptr(), MAX_MESSAGE_SIZE as u32);
                }
                slot.active = false;
                slot.have_mask = 0;
            }
            if slot.active {
                if &slot.sid == sid && slot.base == meta.base {
                    match_idx = Some(i);
                    break;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        let slot_idx = match (match_idx, free_idx) {
            (Some(i), _) => i,
            (None, Some(i)) => {
                let slot = &mut self.slots[i];
                slot.active = true;
                slot.sid = *sid;
                slot.base = meta.base;
                slot.total = meta.total;
                slot.count = meta.count;
                slot.have_mask = 0;
                slot.deadline_ms = now_ms.saturating_add(REASSEMBLY_TTL_MS);
                i
            }
            (None, None) => return Err(MeshError::Rejected),
        };

        let slot = &mut self.slots[slot_idx];
        if slot.total != meta.total || slot.count != meta.count {
            unsafe {
                sys::mesh_crypto_wipe(slot.data.as_mut_ptr(), MAX_MESSAGE_SIZE as u32);
            }
            slot.active = false;
            slot.have_mask = 0;
            return Err(MeshError::Rejected);
        }

        let bit = 1u8 << meta.index;
        let off = usize::from(meta.index) * CHUNK_CAP;
        if (slot.have_mask & bit) != 0 {
            if &slot.data[off..off + payload.len()] != payload {
                return Err(MeshError::Rejected);
            }
        } else {
            slot.data[off..off + payload.len()].copy_from_slice(payload);
            slot.have_mask |= bit;
        }

        let full_mask = if slot.count == 8 {
            0xffu8
        } else {
            (1u8 << slot.count) - 1
        };
        if slot.have_mask == full_mask {
            let total = usize::from(slot.total);
            let completed = slot.data[..total].to_vec();
            unsafe {
                sys::mesh_crypto_wipe(slot.data.as_mut_ptr(), MAX_MESSAGE_SIZE as u32);
            }
            slot.active = false;
            slot.have_mask = 0;
            return Ok(Some(completed));
        }

        Ok(None)
    }
}

impl Drop for MessageReassembler {
    fn drop(&mut self) {
        self.clear();
    }
}
