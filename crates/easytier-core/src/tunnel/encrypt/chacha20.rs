use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, aead::AeadInOut};

use crate::packet::ZCPacket;

use super::{Encryptor, Error, aead_decrypt_packet, aead_encrypt_packet};

#[derive(Clone)]
pub struct ChaCha20Cipher {
    cipher: Box<ChaCha20Poly1305>,
}

impl ChaCha20Cipher {
    pub fn new(key: [u8; 32]) -> Self {
        let key: &Key = &key.into();
        Self {
            cipher: Box::new(ChaCha20Poly1305::new(key)),
        }
    }
}

impl Encryptor for ChaCha20Cipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        aead_decrypt_packet(zc_packet, |tail, payload, text_len| {
            let nonce = tail.nonce.into();
            let tag = tail.tag.into();
            self.cipher
                .decrypt_inout_detached(&nonce, &[], (&mut payload[..text_len]).into(), &tag)
                .map(|()| text_len)
                .map_err(|_| Error::DecryptionFailed)
        })
    }

    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        self.encrypt_with_nonce(zc_packet, None)
    }

    fn encrypt_with_nonce(
        &self,
        zc_packet: &mut ZCPacket,
        nonce: Option<&[u8]>,
    ) -> Result<(), Error> {
        aead_encrypt_packet(zc_packet, nonce, |nonce_bytes, payload| {
            let nonce = (*nonce_bytes).into();
            self.cipher
                .encrypt_inout_detached(&nonce, &[], payload.into())
                .map(Into::into)
                .map_err(|_| Error::EncryptionFailed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::ChaCha20Cipher;
    use crate::tunnel::encrypt::tests::assert_encryptor_round_trip;

    #[test]
    fn test_chacha20_cipher() {
        assert_encryptor_round_trip(&ChaCha20Cipher::new([7u8; 32]), b"Hello, ChaCha20");
    }
}
