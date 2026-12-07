use std::{io, net::IpAddr, task::Poll};

use crate::{
    imports::{
        cancel_operation, start_dns_resolve, start_dns_srv, start_dns_txt, take_dns_resolve,
        take_dns_srv, take_dns_txt,
    },
    wire::{
        common::status,
        dns::{decode_addresses, decode_srv, decode_txt, encode_query},
    },
};
use easytier_core::host::{
    dns::{DnsQuery, DnsSrvRecord, HostDnsIo},
    socket::HostOperationId,
};

const MAX_DNS_RESULT_LEN: usize = 1024 * 1024;

/// 使用 WASI 宿主导入执行 DNS 查询的适配器。
#[derive(Default)]
pub struct WasiHostDnsIo;

impl HostDnsIo for WasiHostDnsIo {
    fn submit_resolve(&self, operation: HostOperationId, query: &DnsQuery) -> io::Result<()> {
        submit_query("start_dns_resolve", operation, query, start_dns_resolve)
    }

    fn take_resolve(&self, operation: HostOperationId) -> Poll<io::Result<Vec<IpAddr>>> {
        take_result(
            "take_dns_resolve",
            operation,
            take_dns_resolve,
            decode_addresses,
        )
    }

    fn submit_txt(&self, operation: HostOperationId, query: &DnsQuery) -> io::Result<()> {
        submit_query("start_dns_txt", operation, query, start_dns_txt)
    }

    fn take_txt(&self, operation: HostOperationId) -> Poll<io::Result<String>> {
        take_result("take_dns_txt", operation, take_dns_txt, decode_txt)
    }

    fn submit_srv(&self, operation: HostOperationId, query: &DnsQuery) -> io::Result<()> {
        submit_query("start_dns_srv", operation, query, start_dns_srv)
    }

    fn take_srv(&self, operation: HostOperationId) -> Poll<io::Result<Vec<DnsSrvRecord>>> {
        take_result("take_dns_srv", operation, take_dns_srv, decode_srv)
    }

    fn cancel_operation(&self, operation: HostOperationId) -> io::Result<()> {
        status("cancel_operation", unsafe { cancel_operation(operation.0) })
    }
}

fn submit_query(
    name: &'static str,
    operation: HostOperationId,
    query: &DnsQuery,
    submit: unsafe extern "C" fn(u64, u32, u32) -> i32,
) -> io::Result<()> {
    let encoded = encode_query(query)?;
    let length = u32::try_from(encoded.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS query is too long"))?;
    status(name, unsafe {
        submit(operation.0, encoded.as_ptr() as u32, length)
    })
}

fn take_result<T>(
    name: &'static str,
    operation: HostOperationId,
    take: unsafe extern "C" fn(u64, u32, u32) -> i32,
    decode: fn(&[u8]) -> io::Result<T>,
) -> Poll<io::Result<T>> {
    match super::take_host_bytes(name, operation, MAX_DNS_RESULT_LEN, take) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Ok(encoded)) => Poll::Ready(decode(&encoded)),
        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
    }
}
