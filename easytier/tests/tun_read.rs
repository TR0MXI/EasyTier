#![cfg(all(feature = "tun", target_os = "macos"))]

use easytier::instance::virtual_nic::TunStream;
use easytier_core::packet::{TAIL_RESERVED_SIZE, ZCPacketType};
use futures::StreamExt;
use std::{
    os::{fd::IntoRawFd, unix::net::UnixDatagram},
    sync::Arc,
};
use tun_rs::AsyncDevice;

#[tokio::test]
async fn tun_reads_keep_packet_boundaries_and_reserved_space() {
    for has_packet_info in [false, true] {
        let (rx, tx) = UnixDatagram::pair().unwrap();
        socket2::SockRef::from(&tx)
            .set_send_buffer_size(16 * 1024)
            .unwrap();
        // macOS accepts a packet-oriented fd; the socket pair also preserves datagrams.
        let device = unsafe { AsyncDevice::from_fd(rx.into_raw_fd()) }.unwrap();
        device.set_ignore_packet_info(false);
        let mut stream = TunStream::new(Arc::new(device), has_packet_info);
        let info_len = if has_packet_info { 4 } else { 0 };
        let prefix = ZCPacketType::NIC.get_packet_offsets().payload_offset - info_len;
        let mut held = Vec::new();
        assert!(futures::poll!(stream.next()).is_pending());
        if has_packet_info {
            tx.send(&[1, 2]).unwrap();
            assert!(stream.next().await.unwrap().is_err());
        }
        for (index, size) in [64, 1400, 2500 - info_len, 64, 64].into_iter().enumerate() {
            let mut wire = vec![0x5a + index as u8; size + info_len];
            wire[..info_len].fill(0);
            wire[info_len] = 0x45;
            tx.send(&wire).unwrap();
            let packet = stream.next().await.unwrap().unwrap();
            assert_eq!(packet.payload(), &wire[info_len..]);
            let mut bytes = packet.inner();
            assert_eq!(&bytes[prefix..], &wire);
            assert!(bytes[..prefix].iter().all(|&b| b == 0));
            let ptr = bytes.as_ptr();
            bytes.extend_from_slice(&[0; TAIL_RESERVED_SIZE]);
            assert_eq!(bytes.as_ptr(), ptr);
            held.push((bytes, wire));
        }
        for (bytes, wire) in held {
            assert_eq!(&bytes[prefix..prefix + wire.len()], &wire);
        }
        tx.send(&[]).unwrap();
        assert!(stream.next().await.is_none());
    }
}
