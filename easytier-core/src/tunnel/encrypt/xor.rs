use crate::packet::ZCPacket;

use super::{Encryptor, Error};

#[derive(Clone)]
pub struct XorCipher {
    pub(crate) key: Vec<u8>,
}

impl XorCipher {
    pub fn new(key: &[u8]) -> Self {
        if key.is_empty() {
            panic!("XOR key cannot be empty");
        }
        Self { key: key.to_vec() }
    }

    fn xor_data(&self, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            *byte ^= self.key[i % self.key.len()];
        }
    }
}

impl Encryptor for XorCipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet
            .peer_manager_header()
            .ok_or(Error::PacketTooShort(zc_packet.buf_len()))?;
        if !pm_header.is_encrypted() {
            return Ok(());
        }

        // XOR 解密（XOR是对称的，加密和解密操作相同）
        self.xor_data(zc_packet.mut_payload());

        let pm_header = zc_packet
            .mut_peer_manager_header()
            .expect("peer manager header verified on entry");
        pm_header.set_encrypted(false);

        Ok(())
    }

    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet
            .peer_manager_header()
            .ok_or(Error::PacketTooShort(zc_packet.buf_len()))?;
        if pm_header.is_encrypted() {
            tracing::warn!(?zc_packet, "packet is already encrypted");
            return Ok(());
        }

        // XOR 加密
        self.xor_data(zc_packet.mut_payload());

        let pm_header = zc_packet
            .mut_peer_manager_header()
            .expect("peer manager header verified on entry");
        pm_header.set_encrypted(true);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        packet::ZCPacket,
        tunnel::encrypt::{Encryptor, xor::XorCipher},
    };

    #[test]
    fn test_xor_cipher() {
        let key = b"test_key_123456";
        let cipher = XorCipher::new(key);
        let text = b"Hello, World! This is a test message.";
        let mut packet = ZCPacket::new_with_payload(text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        // 加密
        cipher.encrypt(&mut packet).unwrap();
        assert!(packet.peer_manager_header().unwrap().is_encrypted());
        assert_ne!(packet.payload(), text); // 加密后数据应该不同

        // 解密
        cipher.decrypt(&mut packet).unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_encrypted());
    }

    #[test]
    #[ignore = "release performance baseline"]
    fn bench_xor_encrypt_1200() {
        let cipher = XorCipher::new(&[0x3au8; 16]);
        let mut packet = ZCPacket::new_with_payload(&vec![0x5cu8; 1200]);
        packet.fill_peer_manager_hdr(1, 2, 1);

        for sample in 0..10 {
            let start = std::time::Instant::now();
            for _ in 0..50_000 {
                cipher.encrypt(&mut packet).unwrap();
                cipher.decrypt(&mut packet).unwrap();
                std::hint::black_box(packet.payload()[0]);
            }
            if sample > 0 {
                println!(
                    "xor_encrypt_1200_ns {}",
                    start.elapsed().as_nanos() / 50_000
                );
            }
        }
    }
}
