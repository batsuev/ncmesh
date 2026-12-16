//! Versioned private shares. The encapsulation key stays off the public wire.
//! The serialized pair is a bearer credential even though both fields are public keys.
use crate::address::{decode_b64url, encode_b64url};
use crate::protobuf::{ContactKeys, PrivateAddress};
use crate::{KEM_EK_SIZE, KemDecapsKey, MeshError, NodeId, PublicKey, VerifiedEnrollPush, sys};
use std::sync::Arc;

const VERSION: u32 = 1;
const SHARE_BYTES: usize = sys::MESH_PK_SIZE + KEM_EK_SIZE + 11;
pub(crate) const SHARE_CHARS: usize = SHARE_BYTES * 4 / 3;
pub(crate) type Sealed = [u8; sys::MESH_INTRO_SIZE];
type Nonce = [u8; sys::MESH_ENROLL_NONCE_SIZE];

struct Sensitive(Vec<u8>);
impl Drop for Sensitive {
    fn drop(&mut self) {
        unsafe { sys::mesh_crypto_wipe(self.0.as_mut_ptr(), self.0.len() as u32) }
    }
}

pub(crate) struct Contact {
    pub(crate) verification: PublicKey,
}

impl Drop for Contact {
    fn drop(&mut self) {
        unsafe { sys::mesh_crypto_wipe(self.verification.1.as_mut_ptr(), KEM_EK_SIZE as u32) }
    }
}

impl Contact {
    pub(crate) fn new(verification: PublicKey) -> Arc<Self> {
        Arc::new(Self { verification })
    }
    fn bytes(&self) -> Sensitive {
        let keys = Sensitive(
            ContactKeys {
                verification_key: self.verification.as_bytes(),
                encapsulation_key: &self.verification.1,
            }
            .encode(),
        );
        Sensitive(
            PrivateAddress {
                version: VERSION,
                content: &keys.0,
            }
            .encode(),
        )
    }
    pub(crate) fn encode(&self) -> String {
        encode_b64url(&self.bytes().0)
    }
    pub(crate) fn decode(text: &str) -> Result<Arc<Self>, MeshError> {
        let invalid = MeshError::InvalidArgument("invalid private address");
        if text.len() != SHARE_CHARS {
            return Err(invalid);
        }
        let mut bytes = Sensitive(vec![0; SHARE_BYTES]);
        if decode_b64url(text, &mut bytes.0)? != SHARE_BYTES {
            return Err(invalid);
        }
        let outer = PrivateAddress::read(&bytes.0).ok_or(MeshError::Rejected)?;
        if outer.version != VERSION {
            return Err(MeshError::InvalidArgument(
                "unsupported private address version",
            ));
        }
        let keys = ContactKeys::read(outer.content).ok_or(MeshError::Rejected)?;
        let pk = PublicKey::from_bytes(
            keys.verification_key
                .try_into()
                .map_err(|_| MeshError::Rejected)?,
        );
        let ek = keys
            .encapsulation_key
            .try_into()
            .map_err(|_| MeshError::Rejected)?;
        let result = Self::new(PublicKey(pk.0, ek));
        if result.verification.1.iter().all(|b| *b == 0)
            || pk.as_bytes().iter().all(|b| *b == 0)
            || result.bytes().0 != bytes.0
        {
            return Err(invalid);
        }
        Ok(result)
    }
    pub(crate) fn credential(&self) -> [u8; 32] {
        let mut hash = crate::hmac_sha384(b"mesh-contact-v1", &self.bytes().0);
        let mut secret = [0; 32];
        secret.copy_from_slice(&hash[..32]);
        unsafe { sys::mesh_crypto_wipe(hash.as_mut_ptr(), hash.len() as u32) };
        secret
    }
    pub(crate) fn seal(&self, local: &PublicKey, nonce: &Nonce) -> Result<Box<Sealed>, MeshError> {
        let mut out = Box::new([0; sys::MESH_INTRO_SIZE]);
        let mut keys = local.contact_bytes()?;
        let rc = unsafe {
            sys::mesh_intro_seal(
                out.as_mut_ptr(),
                self.verification.1.as_ptr(),
                nonce.as_ptr(),
                local.node_id().as_bytes().as_ptr(),
                self.verification.node_id().as_bytes().as_ptr(),
                keys.as_ptr(),
            )
        };
        unsafe { sys::mesh_crypto_wipe(keys.as_mut_ptr(), keys.len() as u32) };
        if rc == sys::MESH_OK {
            Ok(out)
        } else {
            Err(MeshError::Rejected)
        }
    }
}

pub(crate) fn open(
    dk: &KemDecapsKey,
    nonce: &Nonce,
    sender: &NodeId,
    target: &NodeId,
    sealed: &Sealed,
) -> Result<PublicKey, MeshError> {
    let mut pk = [0; PublicKey::CONTACT_SIZE];
    let rc = unsafe {
        sys::mesh_intro_open(
            pk.as_mut_ptr(),
            dk.0.as_ptr(),
            nonce.as_ptr(),
            sender.as_bytes().as_ptr(),
            target.as_bytes().as_ptr(),
            sealed.as_ptr(),
        )
    };
    let key = if rc == sys::MESH_OK {
        PublicKey::from_contact_bytes(&pk)
    } else {
        Err(MeshError::Rejected)
    };
    unsafe { sys::mesh_crypto_wipe(pk.as_mut_ptr(), pk.len() as u32) };
    key
}

pub(crate) fn authenticates(v: &VerifiedEnrollPush, target: &NodeId, secret: &[u8; 32]) -> bool {
    let part = v.part;
    if usize::from(part) >= sys::MESH_INTRO_PARTS {
        return false;
    }
    let mut tag = [0; sys::MESH_HASH_SIZE];
    unsafe {
        sys::mesh_intro_tag(
            tag.as_mut_ptr(),
            secret.as_ptr(),
            v.nonce.as_ptr(),
            v.sender_id.as_bytes().as_ptr(),
            target.as_bytes().as_ptr(),
            part,
            v.chunk.as_ptr(),
        )
    };
    crate::constant_time_eq(&tag, &v.invite_tag)
}

pub(crate) fn pushes(
    cookie: &[u8],
    sender: &NodeId,
    target: &NodeId,
    nonce: &Nonce,
    sealed: &Sealed,
    secret: &[u8; 32],
) -> Result<[[u8; sys::MESH_INTRO_PUSH_SIZE]; sys::MESH_INTRO_PARTS], MeshError> {
    if cookie.len() != sys::MESH_ENROLL_HELLO_SIZE {
        return Err(MeshError::Rejected);
    }
    let mut packets = [[0; sys::MESH_INTRO_PUSH_SIZE]; sys::MESH_INTRO_PARTS];
    for (i, pkt) in packets.iter_mut().enumerate() {
        let rc = unsafe {
            sys::mesh_intro_push(
                pkt.as_mut_ptr(),
                i as u8,
                cookie.as_ptr(),
                sender.as_bytes().as_ptr(),
                target.as_bytes().as_ptr(),
                nonce.as_ptr(),
                sealed.as_ptr(),
                secret.as_ptr(),
            )
        };
        if rc != sys::MESH_OK {
            return Err(MeshError::Rejected);
        }
    }
    Ok(packets)
}
