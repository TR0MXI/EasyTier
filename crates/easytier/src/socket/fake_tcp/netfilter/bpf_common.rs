use std::{
    io,
    net::{IpAddr, SocketAddr},
};

pub(super) const ETH_HDR_LEN: usize = 14;
pub(super) const IPPROTO_TCP_U32: u32 = 6;

pub(super) const BPF_LD: u16 = 0x00;
pub(super) const BPF_LDX: u16 = 0x01;
pub(super) const BPF_JMP: u16 = 0x05;
pub(super) const BPF_RET: u16 = 0x06;

pub(super) const BPF_W: u16 = 0x00;
pub(super) const BPF_H: u16 = 0x08;
pub(super) const BPF_B: u16 = 0x10;

pub(super) const BPF_ABS: u16 = 0x20;
pub(super) const BPF_IND: u16 = 0x40;
pub(super) const BPF_MSH: u16 = 0xa0;

pub(super) const BPF_JA: u16 = 0x00;
pub(super) const BPF_JEQ: u16 = 0x10;
#[cfg(target_os = "linux")]
const BPF_JSET: u16 = 0x40;

pub(super) const BPF_K: u16 = 0x00;

#[cfg(target_os = "linux")]
const IPV4_FRAGMENT_OFFSET_MASK: u32 = 0x1fff;

#[cfg(target_os = "linux")]
pub(super) type BpfInsn = nix::libc::sock_filter;

#[cfg(not(target_os = "linux"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct BpfInsn {
    pub(super) code: u16,
    pub(super) jt: u8,
    pub(super) jf: u8,
    pub(super) k: u32,
}

pub(super) fn stmt(code: u16, k: u32) -> BpfInsn {
    BpfInsn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jeq(k: u32, jt: u8, jf: u8) -> BpfInsn {
    BpfInsn {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt,
        jf,
        k,
    }
}

#[cfg(target_os = "linux")]
fn jset(k: u32, jt: u8, jf: u8) -> BpfInsn {
    BpfInsn {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt,
        jf,
        k,
    }
}

pub(super) fn ja(k: u32) -> BpfInsn {
    BpfInsn {
        code: BPF_JMP | BPF_JA,
        jt: 0,
        jf: 0,
        k,
    }
}

#[derive(Clone, Copy)]
pub(super) struct Label(usize);

struct ConditionalJumpPatch {
    idx: usize,
    t: Label,
    f: Label,
}

struct JaPatch {
    idx: usize,
    target: Label,
}

pub(super) struct BpfBuilder {
    insns: Vec<BpfInsn>,
    labels: Vec<Option<usize>>,
    conditional_jump_patches: Vec<ConditionalJumpPatch>,
    ja_patches: Vec<JaPatch>,
}

impl BpfBuilder {
    pub(super) fn new() -> Self {
        Self {
            insns: Vec::new(),
            labels: Vec::new(),
            conditional_jump_patches: Vec::new(),
            ja_patches: Vec::new(),
        }
    }

    pub(super) fn new_label(&mut self) -> Label {
        let idx = self.labels.len();
        self.labels.push(None);
        Label(idx)
    }

    pub(super) fn set_label(&mut self, label: Label) {
        self.labels[label.0] = Some(self.insns.len());
    }

    pub(super) fn push(&mut self, insn: BpfInsn) {
        self.insns.push(insn);
    }

    pub(super) fn push_jeq(&mut self, k: u32, t: Label, f: Label) {
        let idx = self.insns.len();
        self.insns.push(jeq(k, 0, 0));
        self.conditional_jump_patches
            .push(ConditionalJumpPatch { idx, t, f });
    }

    #[cfg(target_os = "linux")]
    pub(super) fn push_jset(&mut self, k: u32, t: Label, f: Label) {
        let idx = self.insns.len();
        self.insns.push(jset(k, 0, 0));
        self.conditional_jump_patches
            .push(ConditionalJumpPatch { idx, t, f });
    }

    pub(super) fn push_ja(&mut self, target: Label) {
        let idx = self.insns.len();
        self.insns.push(ja(0));
        self.ja_patches.push(JaPatch { idx, target });
    }

    pub(super) fn finish(mut self) -> io::Result<Vec<BpfInsn>> {
        for patch in self.conditional_jump_patches {
            let ConditionalJumpPatch { idx, t, f } = patch;
            let cur = idx + 1;
            let t_pos =
                self.labels.get(t.0).and_then(|v| *v).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unresolved label")
                })?;
            let f_pos =
                self.labels.get(f.0).and_then(|v| *v).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unresolved label")
                })?;

            if t_pos < cur || f_pos < cur {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backward bpf jump",
                ));
            }

            let jt: u8 = (t_pos - cur)
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bpf jump too far"))?;
            let jf: u8 = (f_pos - cur)
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bpf jump too far"))?;

            self.insns[idx].jt = jt;
            self.insns[idx].jf = jf;
        }

        for patch in self.ja_patches {
            let JaPatch { idx, target } = patch;
            let cur = idx + 1;
            let t_pos =
                self.labels.get(target.0).and_then(|v| *v).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unresolved label")
                })?;
            if t_pos < cur {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backward bpf jump",
                ));
            }
            self.insns[idx].k = (t_pos - cur) as u32;
        }

        Ok(self.insns)
    }
}

pub(super) fn check_addr_family_match(
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
) -> io::Result<()> {
    if let Some(src) = src_addr
        && src.is_ipv4() != dst_addr.is_ipv4()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "src/dst addr family mismatch",
        ));
    }
    Ok(())
}

/// Emit classic BPF bytecode matching TCP packets starting at IP header offset `base`.
pub(super) fn emit_tcp_filter_body(
    b: &mut BpfBuilder,
    base: u32,
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
    #[cfg(target_os = "linux")] check_ipv4_fragment: bool,
    l_accept: Label,
    l_reject: Label,
) {
    if dst_addr.is_ipv4() {
        let l_v4_proto_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_B | BPF_ABS, base + 9));
        b.push_jeq(IPPROTO_TCP_U32, l_v4_proto_ok, l_reject);
        b.set_label(l_v4_proto_ok);

        #[cfg(target_os = "linux")]
        if check_ipv4_fragment {
            let l_v4_fragment_ok = b.new_label();
            b.push(stmt(BPF_LD | BPF_H | BPF_ABS, base + 6));
            b.push_jset(IPV4_FRAGMENT_OFFSET_MASK, l_reject, l_v4_fragment_ok);
            b.set_label(l_v4_fragment_ok);
        }

        let IpAddr::V4(dst_ip) = dst_addr.ip() else {
            unreachable!();
        };
        let l_v4_dstip_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_W | BPF_ABS, base + 16));
        b.push_jeq(u32::from(dst_ip), l_v4_dstip_ok, l_reject);
        b.set_label(l_v4_dstip_ok);

        if let Some(src) = src_addr {
            let IpAddr::V4(src_ip) = src.ip() else {
                unreachable!();
            };
            let l_v4_srcip_ok = b.new_label();
            b.push(stmt(BPF_LD | BPF_W | BPF_ABS, base + 12));
            b.push_jeq(u32::from(src_ip), l_v4_srcip_ok, l_reject);
            b.set_label(l_v4_srcip_ok);
        }

        b.push(stmt(BPF_LDX | BPF_B | BPF_MSH, base));

        let l_v4_dstport_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_H | BPF_IND, base + 2));
        b.push_jeq(dst_addr.port() as u32, l_v4_dstport_ok, l_reject);
        b.set_label(l_v4_dstport_ok);

        if let Some(src) = src_addr {
            b.push(stmt(BPF_LD | BPF_H | BPF_IND, base));
            b.push_jeq(src.port() as u32, l_accept, l_reject);
        } else {
            b.push_ja(l_accept);
        }
    } else {
        let l_v6_proto_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_B | BPF_ABS, base + 6));
        b.push_jeq(IPPROTO_TCP_U32, l_v6_proto_ok, l_reject);
        b.set_label(l_v6_proto_ok);

        let IpAddr::V6(dst_ip) = dst_addr.ip() else {
            unreachable!();
        };
        for (i, chunk) in dst_ip.octets().as_chunks::<4>().0.iter().enumerate() {
            let off = base + 24 + (i * 4) as u32;
            let l_ok = b.new_label();
            b.push(stmt(BPF_LD | BPF_W | BPF_ABS, off));
            b.push_jeq(u32::from_be_bytes(*chunk), l_ok, l_reject);
            b.set_label(l_ok);
        }

        if let Some(src) = src_addr {
            let IpAddr::V6(src_ip) = src.ip() else {
                unreachable!();
            };
            for (i, chunk) in src_ip.octets().as_chunks::<4>().0.iter().enumerate() {
                let off = base + 8 + (i * 4) as u32;
                let l_ok = b.new_label();
                b.push(stmt(BPF_LD | BPF_W | BPF_ABS, off));
                b.push_jeq(u32::from_be_bytes(*chunk), l_ok, l_reject);
                b.set_label(l_ok);
            }
        }

        let l_v6_dstport_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_H | BPF_ABS, base + 40 + 2));
        b.push_jeq(dst_addr.port() as u32, l_v6_dstport_ok, l_reject);
        b.set_label(l_v6_dstport_ok);

        if let Some(src) = src_addr {
            b.push(stmt(BPF_LD | BPF_H | BPF_ABS, base + 40));
            b.push_jeq(src.port() as u32, l_accept, l_reject);
        } else {
            b.push_ja(l_accept);
        }
    }
}
