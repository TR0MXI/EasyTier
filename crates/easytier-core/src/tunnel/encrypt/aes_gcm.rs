use aes_gcm::{Aes128Gcm, Aes256Gcm, Key, KeyInit, aead::AeadInOut};

use crate::packet::ZCPacket;

use super::{Encryptor, Error, aead_decrypt_packet, aead_encrypt_packet};

#[derive(Clone)]
pub struct AesGcmCipher {
    pub(crate) cipher: AesGcmEnum,
}

#[derive(Clone)]
pub enum AesGcmEnum {
    AES128GCM(Box<Aes128Gcm>),
    AES256GCM(Box<Aes256Gcm>),
}

impl AesGcmCipher {
    pub fn new_128(key: [u8; 16]) -> Self {
        let key: &Key<Aes128Gcm> = &key.into();
        Self {
            cipher: AesGcmEnum::AES128GCM(Box::new(Aes128Gcm::new(key))),
        }
    }
    pub fn new_256(key: [u8; 32]) -> Self {
        let key: &Key<Aes256Gcm> = &key.into();
        Self {
            cipher: AesGcmEnum::AES256GCM(Box::new(Aes256Gcm::new(key))),
        }
    }
}

impl Encryptor for AesGcmCipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        aead_decrypt_packet(zc_packet, |tail, payload, text_len| {
            let nonce = tail.nonce.into();
            let tag = tail.tag.into();
            let buf = (&mut payload[..text_len]).into();
            let rs = match &self.cipher {
                AesGcmEnum::AES128GCM(aes_gcm) => {
                    aes_gcm.decrypt_inout_detached(&nonce, &[], buf, &tag)
                }
                AesGcmEnum::AES256GCM(aes_gcm) => {
                    aes_gcm.decrypt_inout_detached(&nonce, &[], buf, &tag)
                }
            };
            rs.map(|()| text_len).map_err(|e| {
                tracing::debug!(error = %e, "aes-gcm decrypt failed");
                Error::DecryptionFailed
            })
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
            let tag = match &self.cipher {
                AesGcmEnum::AES128GCM(aes_gcm) => {
                    aes_gcm.encrypt_inout_detached(&nonce, &[], payload.into())
                }
                AesGcmEnum::AES256GCM(aes_gcm) => {
                    aes_gcm.encrypt_inout_detached(&nonce, &[], payload.into())
                }
            };
            tag.map(Into::into).map_err(|_| Error::EncryptionFailed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::AesGcmCipher;
    use crate::tunnel::encrypt::tests::assert_encryptor_round_trip;

    #[test]
    fn test_aes_gcm_cipher() {
        assert_encryptor_round_trip(&AesGcmCipher::new_128([0u8; 16]), b"1234567");
        assert_encryptor_round_trip(&AesGcmCipher::new_256([7u8; 32]), b"Hello");
    }
}
