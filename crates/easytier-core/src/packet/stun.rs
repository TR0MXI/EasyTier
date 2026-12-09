//! NAT 探测和端口映射使用的 STUN 属性编解码，遵循 RFC 5389 和 RFC 5780。事务标识使用 `0xdeadbeef` 前缀；探测和应答的网络操作由连接层执行。

use std::net::SocketAddr;

use bytecodec::fixnum::{U32beDecoder, U32beEncoder};
use bytecodec::{ByteCount, Decode, Encode, Eos, Result};
use bytecodec::{SizedEncode, TryTaggedDecode};
use stun_codec::macros::track;
use stun_codec::net::{SocketAddrDecoder, SocketAddrEncoder, socket_addr_xor};
use stun_codec::rfc5389::attributes::{
    MappedAddress, Software, XorMappedAddress, XorMappedAddress2,
};
use stun_codec::rfc5780::attributes::{OtherAddress, ResponseOrigin};
use stun_codec::{AttributeType, Message, TransactionId, define_attribute_enums};

macro_rules! impl_decode {
    ($decoder:ty, $item:ident, $and_then:expr) => {
        impl Decode for $decoder {
            type Item = $item;

            fn decode(&mut self, buf: &[u8], eos: Eos) -> Result<usize> {
                track!(self.0.decode(buf, eos))
            }

            fn finish_decoding(&mut self) -> Result<Self::Item> {
                track!(self.0.finish_decoding()).and_then($and_then)
            }

            fn requiring_bytes(&self) -> ByteCount {
                self.0.requiring_bytes()
            }

            fn is_idle(&self) -> bool {
                self.0.is_idle()
            }
        }
        impl TryTaggedDecode for $decoder {
            type Tag = AttributeType;

            fn try_start_decoding(&mut self, attr_type: Self::Tag) -> Result<bool> {
                Ok(attr_type.as_u16() == $item::CODEPOINT)
            }
        }
    };
}

macro_rules! impl_encode {
    ($encoder:ty, $item:ty, $map_from:expr) => {
        impl Encode for $encoder {
            type Item = $item;

            fn encode(&mut self, buf: &mut [u8], eos: Eos) -> Result<usize> {
                track!(self.0.encode(buf, eos))
            }

            #[allow(clippy::redundant_closure_call)]
            fn start_encoding(&mut self, item: Self::Item) -> Result<()> {
                track!(self.0.start_encoding($map_from(item)))
            }

            fn requiring_bytes(&self) -> ByteCount {
                self.0.requiring_bytes()
            }

            fn is_idle(&self) -> bool {
                self.0.is_idle()
            }
        }
        impl SizedEncode for $encoder {
            fn exact_requiring_bytes(&self) -> u64 {
                self.0.exact_requiring_bytes()
            }
        }
    };
}

macro_rules! define_xor_addr_attribute {
    (
        $(#[$attr_meta:meta])*
        $name:ident,
        codepoint = $codepoint:literal,
        new_doc = $new_doc:literal,
        decoder = $decoder:ident,
        decoder_doc = $decoder_doc:literal,
        decoder_new_doc = $decoder_new_doc:literal,
        encoder = $encoder:ident,
        encoder_doc = $encoder_doc:literal,
        encoder_new_doc = $encoder_new_doc:literal
    ) => {
        $(#[$attr_meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(SocketAddr);

        impl $name {
            /// 该属性在线格式中的类型编号。
            pub const CODEPOINT: u16 = $codepoint;

            #[doc = $new_doc]
            pub fn new(addr: SocketAddr) -> Self {
                Self(addr)
            }

            /// 返回属性中的套接字地址。
            pub fn address(&self) -> SocketAddr {
                self.0
            }
        }

        impl stun_codec::Attribute for $name {
            type Decoder = $decoder;
            type Encoder = $encoder;

            fn get_type(&self) -> AttributeType {
                AttributeType::new(Self::CODEPOINT)
            }

            fn before_encode<A: stun_codec::Attribute>(
                &mut self,
                message: &Message<A>,
            ) -> bytecodec::Result<()> {
                self.0 = socket_addr_xor(self.0, message.transaction_id());
                Ok(())
            }

            fn after_decode<A: stun_codec::Attribute>(
                &mut self,
                message: &Message<A>,
            ) -> bytecodec::Result<()> {
                self.0 = socket_addr_xor(self.0, message.transaction_id());
                Ok(())
            }
        }

        #[doc = $decoder_doc]
        #[derive(Debug, Default)]
        pub struct $decoder(SocketAddrDecoder);

        impl $decoder {
            #[doc = $decoder_new_doc]
            pub fn new() -> Self {
                Self::default()
            }
        }
        impl_decode!($decoder, $name, |item| Ok($name(item)));

        #[doc = $encoder_doc]
        #[derive(Debug, Default)]
        pub struct $encoder(SocketAddrEncoder);

        impl $encoder {
            #[doc = $encoder_new_doc]
            pub fn new() -> Self {
                Self::default()
            }
        }
        impl_encode!($encoder, $name, |item: Self::Item| item.0);
    };
}

define_xor_addr_attribute!(
    /// STUN 响应中的备用服务器地址属性。
    ChangedAddress,
    codepoint = 0x0005,
    new_doc = "将套接字地址封装为 CHANGED-ADDRESS 属性。",
    decoder = ChangedAddressDecoder,
    decoder_doc = "备用地址属性的解码器。",
    decoder_new_doc = "创建 CHANGED-ADDRESS 属性解码器。",
    encoder = ChangedAddressEncoder,
    encoder_doc = "备用地址属性的编码器。",
    encoder_new_doc = "创建 CHANGED-ADDRESS 属性编码器。"
);

define_xor_addr_attribute!(
    /// STUN 响应的源地址属性。
    SourceAddress,
    codepoint = 0x0004,
    new_doc = "将套接字地址封装为 SOURCE-ADDRESS 属性。",
    decoder = SourceAddressDecoder,
    decoder_doc = "源地址属性的解码器。",
    decoder_new_doc = "创建 SOURCE-ADDRESS 属性解码器。",
    encoder = SourceAddressEncoder,
    encoder_doc = "源地址属性的编码器。",
    encoder_new_doc = "创建 SOURCE-ADDRESS 属性编码器。"
);

/// [RFC 5780 第 7.2 节](https://datatracker.ietf.org/doc/html/rfc5780#section-7.2) 规定的 `CHANGE-REQUEST` 属性。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChangeRequest(bool, bool);

impl ChangeRequest {
    /// 该属性在线格式中的类型编号。
    pub const CODEPOINT: u16 = 0x0003;

    /// 创建指定更换地址和端口要求的属性。
    pub fn new(ip: bool, port: bool) -> Self {
        ChangeRequest(ip, port)
    }

    /// 判断客户端是否要求服务器从另一个 IP 地址发送绑定响应。
    pub fn ip(&self) -> bool {
        self.0
    }

    /// 判断客户端是否要求服务器从另一个端口发送绑定响应。
    pub fn port(&self) -> bool {
        self.1
    }
}

impl stun_codec::Attribute for ChangeRequest {
    type Decoder = ChangeRequestDecoder;
    type Encoder = ChangeRequestEncoder;

    fn get_type(&self) -> AttributeType {
        AttributeType::new(Self::CODEPOINT)
    }
}

/// [`ChangeRequest`] 属性的解码器。
#[derive(Debug, Default)]
pub struct ChangeRequestDecoder(U32beDecoder);

impl ChangeRequestDecoder {
    /// 创建请求属性解码器。
    pub fn new() -> Self {
        Self::default()
    }
}
impl_decode!(ChangeRequestDecoder, ChangeRequest, |item| {
    Ok(ChangeRequest((item & 0x4) != 0, (item & 0x2) != 0))
});

/// [`ChangeRequest`] 属性的编码器。
#[derive(Debug, Default)]
pub struct ChangeRequestEncoder(U32beEncoder);

impl ChangeRequestEncoder {
    /// 创建请求属性编码器。
    pub fn new() -> Self {
        Self::default()
    }
}
impl_encode!(ChangeRequestEncoder, ChangeRequest, |item: Self::Item| {
    let ip = item.0 as u8;
    let port = item.1 as u8;
    ((ip << 1 | port) << 1) as u32
});

/// 从事务标识提取 32 位编号。
pub fn tid_to_u32(tid: &TransactionId) -> u32 {
    let mut tid_buf = [0u8; 4];
    // 将消息中的事务标识复制到目标缓冲区。
    tid_buf[..].copy_from_slice(&tid.as_bytes()[8..12]);
    u32::from_le_bytes(tid_buf)
}

/// 将 32 位编号编码为 STUN 事务标识。
pub fn u32_to_tid(tid: u32) -> TransactionId {
    let tid_buf = tid.to_le_bytes();
    let mut tid_arr = [0u8; 12];
    tid_arr[..4].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
    tid_arr[8..12].copy_from_slice(&tid_buf);
    TransactionId::new(tid_arr)
}

define_attribute_enums!(
    Attribute,
    AttributeDecoder,
    AttributeEncoder,
    [
        Software,
        MappedAddress,
        XorMappedAddress,
        XorMappedAddress2,
        OtherAddress,
        ChangeRequest,
        ChangedAddress,
        SourceAddress,
        ResponseOrigin
    ]
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn easytier_transaction_id_roundtrips_u32() {
        let tid = u32_to_tid(0x1122_3344);

        assert_eq!(&tid.as_bytes()[..4], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(tid_to_u32(&tid), 0x1122_3344);
    }
}
