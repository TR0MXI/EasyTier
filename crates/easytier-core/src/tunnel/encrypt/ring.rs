use ring::aead::{self, LessSafeKey, UnboundKey};

use crate::packet::{StandardAeadTail, ZCPacket};

use super::{Encryptor, Error, aead_decrypt_packet, aead_encrypt_packet};

pub struct RingCipher(LessSafeKey);

impl RingCipher {
    fn from_key(algorithm: &'static aead::Algorithm, key: &[u8]) -> Self {
        Self(LessSafeKey::new(
            UnboundKey::new(algorithm, key).expect("fixed-size key matches algorithm"),
        ))
    }

    pub fn new_aes128_gcm(key: [u8; 16]) -> Self {
        Self::from_key(&aead::AES_128_GCM, &key)
    }

    pub fn new_aes256_gcm(key: [u8; 32]) -> Self {
        Self::from_key(&aead::AES_256_GCM, &key)
    }

    pub fn new_chacha20(key: [u8; 32]) -> Self {
        Self::from_key(&aead::CHACHA20_POLY1305, &key)
    }
}

impl Encryptor for RingCipher {
    fn decrypt(&self, packet: &mut ZCPacket) -> Result<(), Error> {
        aead_decrypt_packet(packet, |tail, payload, text_len| {
            let text_and_tag_len = text_len + StandardAeadTail::TAG_SIZE;
            let nonce = aead::Nonce::assume_unique_for_key(tail.nonce);
            self.0
                .open_in_place(nonce, aead::Aad::empty(), &mut payload[..text_and_tag_len])
                .map(|_| text_len)
                .map_err(|_| Error::DecryptionFailed)
        })
    }

    fn encrypt(&self, packet: &mut ZCPacket) -> Result<(), Error> {
        self.encrypt_with_nonce(packet, None)
    }

    fn encrypt_with_nonce(&self, packet: &mut ZCPacket, nonce: Option<&[u8]>) -> Result<(), Error> {
        aead_encrypt_packet(packet, nonce, |nonce_bytes, payload| {
            let nonce = aead::Nonce::assume_unique_for_key(*nonce_bytes);
            let tag = self
                .0
                .seal_in_place_separate_tag(nonce, aead::Aad::empty(), payload)
                .map_err(|_| Error::EncryptionFailed)?;
            let mut tag_bytes = [0u8; StandardAeadTail::TAG_SIZE];
            tag_bytes.copy_from_slice(tag.as_ref());
            Ok(tag_bytes)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::encrypt::tests::assert_encryptor_round_trip;

    #[test]
    fn ring_algorithms_round_trip() {
        assert_encryptor_round_trip(
            &RingCipher::new_aes128_gcm([1; 16]),
            b"ring accelerated packet",
        );
        assert_encryptor_round_trip(
            &RingCipher::new_aes256_gcm([2; 32]),
            b"ring accelerated packet",
        );
        assert_encryptor_round_trip(
            &RingCipher::new_chacha20([3; 32]),
            b"ring accelerated packet",
        );
    }

    #[test]
    fn aes128_gcm_matches_standard_vector() {
        let cipher = RingCipher::new_aes128_gcm([0; 16]);
        let mut packet = ZCPacket::new_with_payload(&[0; 16]);
        packet.fill_peer_manager_hdr(0, 0, 0);
        cipher
            .encrypt_with_nonce(&mut packet, Some(&[0; 12]))
            .unwrap();

        assert_eq!(
            packet.payload(),
            &[
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78, 0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2,
                0x12, 0x57, 0xbd, 0xdf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]
        );
    }
}
