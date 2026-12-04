use zerocopy::{FromBytes as _, IntoBytes as _};

use super::{COMPRESSOR_TAIL_SIZE, CompressorAlgo, CompressorTail, ZCPacket};

mod lzo;
mod zstd;

type Error = anyhow::Error;

#[cfg(any(feature = "zstd", feature = "lzo"))]
fn decompressed_size_limit(compressed_len: usize) -> usize {
    compressed_len.saturating_mul(32).max(64 * 1024)
}

#[async_trait::async_trait]
pub trait Compressor {
    async fn compress(
        &self,
        packet: &mut ZCPacket,
        compress_algo: CompressorAlgo,
    ) -> Result<(), Error>;
    async fn decompress(&self, packet: &mut ZCPacket) -> Result<(), Error>;
}

pub struct DefaultCompressor {}

impl Default for DefaultCompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultCompressor {
    pub fn new() -> Self {
        DefaultCompressor {}
    }

    pub async fn compress_raw(
        &self,
        data: &[u8],
        compress_algo: CompressorAlgo,
    ) -> Result<Vec<u8>, Error> {
        match compress_algo {
            CompressorAlgo::ZstdDefault => zstd::compress(data, compress_algo),
            CompressorAlgo::Lzo => lzo::compress(data, compress_algo),
            CompressorAlgo::None => Ok(data.to_vec()),
        }
    }

    pub async fn decompress_raw(
        &self,
        data: &[u8],
        compress_algo: CompressorAlgo,
    ) -> Result<Vec<u8>, Error> {
        decompress_payload(data, compress_algo, None)
    }
}

fn decompress_payload(
    data: &[u8],
    algo: CompressorAlgo,
    expected_len: Option<usize>,
) -> Result<Vec<u8>, Error> {
    match algo {
        CompressorAlgo::ZstdDefault => zstd::decompress(data, algo, expected_len),
        CompressorAlgo::Lzo => lzo::decompress(data, algo),
        CompressorAlgo::None => Ok(data.to_vec()),
    }
}

#[async_trait::async_trait]
impl Compressor for DefaultCompressor {
    async fn compress(
        &self,
        zc_packet: &mut ZCPacket,
        compress_algo: CompressorAlgo,
    ) -> Result<(), Error> {
        if matches!(compress_algo, CompressorAlgo::None) {
            return Ok(());
        }

        let pm_header = zc_packet.peer_manager_header().unwrap();
        if pm_header.is_compressed() {
            return Ok(());
        }

        let tail = CompressorTail::new(compress_algo);
        let buf = self
            .compress_raw(zc_packet.payload(), compress_algo)
            .await?;

        if buf.len() + COMPRESSOR_TAIL_SIZE > pm_header.len.get() as usize {
            // Compressed data is larger than original data, don't compress
            return Ok(());
        }

        zc_packet
            .mut_peer_manager_header()
            .unwrap()
            .set_compressed(true);

        let payload_offset = zc_packet.payload_offset();
        zc_packet.mut_inner().truncate(payload_offset);
        zc_packet.mut_inner().extend_from_slice(&buf);
        zc_packet.mut_inner().extend_from_slice(tail.as_bytes());

        Ok(())
    }

    async fn decompress(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet.peer_manager_header().unwrap();
        if !pm_header.is_compressed() {
            return Ok(());
        }

        let payload_len = zc_packet.payload().len();
        if payload_len < COMPRESSOR_TAIL_SIZE {
            return Err(anyhow::anyhow!("Packet too short: {}", payload_len));
        }

        let text_len = payload_len - COMPRESSOR_TAIL_SIZE;

        let tail = CompressorTail::ref_from_suffix(zc_packet.payload())
            .unwrap()
            .1
            .clone();

        let algo = tail
            .get_algo()
            .ok_or(anyhow::anyhow!("Unknown algo: {:?}", tail))?;

        let expected_len = pm_header.len.get() as usize;
        let buf = decompress_payload(&zc_packet.payload()[..text_len], algo, Some(expected_len))?;

        if buf.len() != expected_len {
            anyhow::bail!(
                "Decompressed length mismatch: decompressed len {} != pm header len {}",
                buf.len(),
                expected_len
            );
        }

        zc_packet
            .mut_peer_manager_header()
            .unwrap()
            .set_compressed(false);

        let payload_offset = zc_packet.payload_offset();
        zc_packet.mut_inner().truncate(payload_offset);
        zc_packet.mut_inner().extend_from_slice(&buf);

        Ok(())
    }
}

pub(super) fn zstd_available() -> bool {
    zstd::AVAILABLE
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    async fn test_compress_algo(compress_algo: CompressorAlgo) {
        let text = vec![b'a'; 4096];
        let mut packet = ZCPacket::new_with_payload(&text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        let compressor = DefaultCompressor {};

        println!(
            "Uncompressed packet: {:?}, len: {}",
            packet,
            packet.payload_len()
        );

        compressor
            .compress(&mut packet, compress_algo)
            .await
            .unwrap();
        println!(
            "Compressed packet: {:?}, len: {}",
            packet,
            packet.payload_len()
        );
        assert!(packet.peer_manager_header().unwrap().is_compressed());

        compressor.decompress(&mut packet).await.unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_compressed());
    }

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    async fn test_short_text_compress_algo(compress_algo: CompressorAlgo) {
        let text = b"1234";
        let mut packet = ZCPacket::new_with_payload(text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        let compressor = DefaultCompressor {};

        // short text can't be compressed
        compressor
            .compress(&mut packet, compress_algo)
            .await
            .unwrap();
        assert!(!packet.peer_manager_header().unwrap().is_compressed());

        compressor.decompress(&mut packet).await.unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_compressed());
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn test_zstd_compress() {
        test_compress_algo(CompressorAlgo::ZstdDefault).await;
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn test_zstd_short_text_compress() {
        test_short_text_compress_algo(CompressorAlgo::ZstdDefault).await;
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn zstd_packet_checks_declared_length_and_output_limit() {
        let compressor = DefaultCompressor::new();
        for (size, declared_len, valid) in [
            (4096, 4095, false),
            (4096, 4097, false),
            (65536, 65536, true),
            (65537, 65537, false),
        ] {
            let payload = vec![b'a'; size];
            let mut packet = ZCPacket::new_with_payload(&payload);
            packet.fill_peer_manager_hdr(1, 2, crate::packet::PacketType::Data as u8);
            compressor
                .compress(&mut packet, CompressorAlgo::ZstdDefault)
                .await
                .unwrap();
            let header = packet.mut_peer_manager_header().unwrap();
            assert!(header.is_compressed());
            header.len.set(declared_len);

            let result = compressor.decompress(&mut packet).await;
            if valid {
                result.unwrap();
                assert_eq!(packet.payload(), payload);
            } else {
                assert!(result.is_err());
                assert!(packet.peer_manager_header().unwrap().is_compressed());
            }
        }
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_compress() {
        test_compress_algo(CompressorAlgo::Lzo).await;
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_short_text_compress() {
        test_short_text_compress_algo(CompressorAlgo::Lzo).await;
    }

    #[cfg(not(feature = "zstd"))]
    #[tokio::test]
    async fn unavailable_zstd_returns_an_explicit_error() {
        let error = DefaultCompressor::new()
            .compress_raw(b"payload", CompressorAlgo::ZstdDefault)
            .await
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "compression algorithm is unavailable in this build: ZstdDefault"
        );
    }

    #[cfg(not(feature = "lzo"))]
    #[tokio::test]
    async fn unavailable_lzo_returns_an_explicit_error() {
        let compressor = DefaultCompressor::new();
        for result in [
            compressor
                .compress_raw(b"payload", CompressorAlgo::Lzo)
                .await,
            compressor
                .decompress_raw(b"payload", CompressorAlgo::Lzo)
                .await,
        ] {
            assert_eq!(
                result.unwrap_err().to_string(),
                "compression algorithm is unavailable in this build: Lzo"
            );
        }
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_decompress_output_limit() {
        let compressor = DefaultCompressor::new();
        for size in [64 * 1024, 64 * 1024 + 1] {
            let text = vec![b'a'; size];
            let compressed = compressor
                .compress_raw(&text, CompressorAlgo::Lzo)
                .await
                .unwrap();
            assert!(compressed.len() * 32 < 64 * 1024);

            let result = compressor
                .decompress_raw(&compressed, CompressorAlgo::Lzo)
                .await;
            if size == 64 * 1024 {
                assert_eq!(result.unwrap(), text);
            } else {
                assert!(matches!(
                    result.unwrap_err().downcast_ref::<lzokay_native::Error>(),
                    Some(lzokay_native::Error::OutputOverrun)
                ));
            }
        }
    }
}
