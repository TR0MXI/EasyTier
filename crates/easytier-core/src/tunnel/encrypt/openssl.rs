use std::cell::RefCell;

use openssl::symm::{Cipher, Crypter, Mode};

use crate::packet::{StandardAeadTail, ZCPacket};

use super::{Encryptor, Error, aead_decrypt_packet, aead_encrypt_packet};

thread_local! {
    static OPENSSL_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone)]
pub struct OpenSslCipher {
    cipher: OpenSslCipherKind,
}

#[derive(Clone, Copy)]
enum OpenSslCipherKind {
    Aes128Gcm([u8; 16]),
    Aes256Gcm([u8; 32]),
    ChaCha20Poly1305([u8; 32]),
}

impl OpenSslCipher {
    pub fn new_aes128_gcm(key: [u8; 16]) -> Self {
        Self {
            cipher: OpenSslCipherKind::Aes128Gcm(key),
        }
    }

    pub fn new_aes256_gcm(key: [u8; 32]) -> Self {
        Self {
            cipher: OpenSslCipherKind::Aes256Gcm(key),
        }
    }

    pub fn new_chacha20(key: [u8; 32]) -> Self {
        Self {
            cipher: OpenSslCipherKind::ChaCha20Poly1305(key),
        }
    }

    fn cipher_and_key(&self) -> (Cipher, &[u8]) {
        match &self.cipher {
            OpenSslCipherKind::Aes128Gcm(key) => (Cipher::aes_128_gcm(), key),
            OpenSslCipherKind::Aes256Gcm(key) => (Cipher::aes_256_gcm(), key),
            OpenSslCipherKind::ChaCha20Poly1305(key) => (Cipher::chacha20_poly1305(), key),
        }
    }
}

fn crypt_in_place(
    crypter: &mut Crypter,
    block_size: usize,
    buf: &mut [u8],
    make_err: impl Fn() -> Error,
) -> Result<usize, Error> {
    let needed = buf.len() + block_size;
    OPENSSL_SCRATCH.with_borrow_mut(|output| {
        if output.len() < needed {
            output.resize(needed, 0);
        }
        let mut written = crypter.update(buf, output).map_err(|_| make_err())?;
        written += crypter
            .finalize(&mut output[written..])
            .map_err(|_| make_err())?;
        buf[..written].copy_from_slice(&output[..written]);
        Ok(written)
    })
}

impl Encryptor for OpenSslCipher {
    fn decrypt(&self, packet: &mut ZCPacket) -> Result<(), Error> {
        aead_decrypt_packet(packet, |tail, payload, text_len| {
            let (cipher, key) = self.cipher_and_key();
            let mut decrypter = Crypter::new(cipher, Mode::Decrypt, key, Some(&tail.nonce))
                .map_err(|_| Error::DecryptionFailed)?;
            decrypter
                .set_tag(&tail.tag)
                .map_err(|_| Error::DecryptionFailed)?;
            crypt_in_place(
                &mut decrypter,
                cipher.block_size(),
                &mut payload[..text_len],
                || Error::DecryptionFailed,
            )
        })
    }

    fn encrypt(&self, packet: &mut ZCPacket) -> Result<(), Error> {
        self.encrypt_with_nonce(packet, None)
    }

    fn encrypt_with_nonce(&self, packet: &mut ZCPacket, nonce: Option<&[u8]>) -> Result<(), Error> {
        aead_encrypt_packet(packet, nonce, |nonce_bytes, payload| {
            let (cipher, key) = self.cipher_and_key();
            let mut encrypter = Crypter::new(cipher, Mode::Encrypt, key, Some(nonce_bytes))
                .map_err(|_| Error::EncryptionFailed)?;
            crypt_in_place(&mut encrypter, cipher.block_size(), payload, || {
                Error::EncryptionFailed
            })?;
            let mut tag = [0u8; StandardAeadTail::TAG_SIZE];
            encrypter
                .get_tag(&mut tag)
                .map_err(|_| Error::EncryptionFailed)?;
            Ok(tag)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::OpenSslCipher;
    use crate::tunnel::encrypt::tests::assert_encryptor_round_trip;

    #[test]
    fn openssl_algorithms_round_trip() {
        assert_encryptor_round_trip(
            &OpenSslCipher::new_aes128_gcm([1; 16]),
            b"openssl accelerated packet",
        );
        assert_encryptor_round_trip(
            &OpenSslCipher::new_aes256_gcm([2; 32]),
            b"openssl accelerated packet",
        );
        assert_encryptor_round_trip(
            &OpenSslCipher::new_chacha20([3; 32]),
            b"openssl accelerated packet",
        );
    }
}
