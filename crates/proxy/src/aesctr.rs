//! AES-CTR helper shared by the private protocols that wrap their stream in one
//! continuous big-endian counter mode keystream.

use std::io;

use aes::{Aes128, Aes192, Aes256};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};

pub(crate) enum AesCtr {
    A128(Ctr128BE<Aes128>),
    A192(Ctr128BE<Aes192>),
    A256(Ctr128BE<Aes256>),
}

impl AesCtr {
    pub(crate) fn new(key: &[u8], iv: &[u8; 16]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-CTR key length");
        let cipher = match key.len() {
            16 => {
                AesCtr::A128(Ctr128BE::<Aes128>::new_from_slices(key, iv).map_err(|_| invalid())?)
            }
            24 => {
                AesCtr::A192(Ctr128BE::<Aes192>::new_from_slices(key, iv).map_err(|_| invalid())?)
            }
            32 => {
                AesCtr::A256(Ctr128BE::<Aes256>::new_from_slices(key, iv).map_err(|_| invalid())?)
            }
            _ => return Err(invalid()),
        };
        Ok(cipher)
    }

    pub(crate) fn apply(&mut self, data: &mut [u8]) {
        match self {
            AesCtr::A128(cipher) => cipher.apply_keystream(data),
            AesCtr::A192(cipher) => cipher.apply_keystream(data),
            AesCtr::A256(cipher) => cipher.apply_keystream(data),
        }
    }
}
