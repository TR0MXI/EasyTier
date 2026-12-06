use reed_solomon_erasure::galois_8::{div, mul_slice, mul_slice_xor};

use crate::{
    foundation::time::{Duration, Instant},
    packet::PEER_MANAGER_HEADER_SIZE,
};

use super::wire;

pub(super) const WINDOW: usize = 20;
pub(super) const RECEIVE_WINDOW: usize = 128;
pub(super) const EQUATION_LIMIT: usize = 64;
pub(super) const RECOVERY_LIFETIME: Duration = Duration::from_millis(200);

/// 为修复帧中每个位置独立导出非零系数。回绕算术和常量均是线格式的一部分。
pub(super) fn coefficient(repair: u32, index: usize) -> u8 {
    let mut value = ((repair as u64) << 32) | index as u64;
    value = value.wrapping_add(0x9e3779b97f4a7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
    value ^= value >> 31;
    (value % 255 + 1) as u8
}

/// 将修复符号直接编码进已清零的目标缓冲区，避免中间 `Vec` 分配与拷贝。
pub(super) fn encode_repair_into<'a, I>(repair: u32, sources: I, output: &mut [u8])
where
    I: IntoIterator<Item = &'a [u8]>,
{
    for (index, source) in sources.into_iter().enumerate() {
        mul_slice_xor(
            coefficient(repair, index),
            source,
            &mut output[..source.len()],
        );
    }
}

/// 符号由小端 u16 长度和一个完整节点包构成，较短的符号按末尾补零处理。
#[cfg(test)]
pub(super) fn encode_repair<'a, I>(repair: u32, sources: I) -> Vec<u8>
where
    I: IntoIterator<Item = &'a [u8]>,
    I::IntoIter: Clone,
{
    let sources = sources.into_iter();
    let len = sources.clone().map(<[u8]>::len).max().unwrap_or(0);
    let mut output = vec![0; len];
    encode_repair_into(repair, sources, &mut output);
    output
}

struct Symbol {
    data: Vec<u8>,
    original: bool,
    pending: bool,
}

#[derive(Default)]
struct Slot {
    id: Option<u64>,
    first: Option<Instant>,
    expired: bool,
    symbol: Option<Symbol>,
}

struct Row {
    coefficients: [u8; RECEIVE_WINDOW],
    data: Vec<u8>,
    first: Instant,
}

impl Row {
    fn pivot(&self) -> Option<usize> {
        self.coefficients.iter().position(|&value| value != 0)
    }

    fn add_data(&mut self, factor: u8, data: &[u8]) {
        if self.data.len() < data.len() {
            self.data.reserve_exact(data.len() - self.data.len());
            self.data.resize(data.len(), 0);
        }
        mul_slice_xor(factor, data, &mut self.data[..data.len()]);
    }

    fn add_row(&mut self, factor: u8, row: &Row) {
        self.add_data(factor, &row.data);
        mul_slice_xor(factor, &row.coefficients, &mut self.coefficients);
        // 组合后证据的有效期以其中最早过期者为准。
        self.first = self.first.min(row.first);
    }

    fn normalize(&mut self, pivot: usize) {
        let factor = div(1, self.coefficients[pivot]);
        if factor == 1 {
            return;
        }
        let mut coeffs = [0u8; RECEIVE_WINDOW];
        mul_slice(factor, &self.coefficients, &mut coeffs);
        self.coefficients = coeffs;
        let mut scratch = [0u8; 256];
        for chunk in self.data.chunks_mut(scratch.len()) {
            let out = &mut scratch[..chunk.len()];
            mul_slice(factor, chunk, out);
            chunk.copy_from_slice(out);
        }
    }
}

/// 以固定元数据和按需分配的载荷执行增量行消元。列号对应接收窗口槽位，仍有行引用未知源符号时保留该槽位。
pub(super) struct Decoder {
    max_symbol_len: usize,
    slots: Box<[Slot]>,
    rows: Vec<Row>,
    highest: Option<u64>,
    // 逐出条目后，期限可能仍偏早；到期处理会根据剩余证据刷新期限。
    next_expiry: Option<Instant>,
    pending_recovered: bool,
    // 当前窗口中由方程推导（非原始源包）的符号数量；用于判定 0% 丢包早退时 invalid_equations 是否为空操作。
    derived_symbols: usize,
}

impl Decoder {
    pub fn new(max_symbol_len: usize) -> Self {
        Self {
            max_symbol_len: max_symbol_len.min(u16::MAX as usize + 2),
            slots: (0..RECEIVE_WINDOW).map(|_| Slot::default()).collect(),
            rows: Vec::with_capacity(EQUATION_LIMIT),
            highest: None,
            next_expiry: None,
            pending_recovered: false,
            derived_symbols: 0,
        }
    }

    #[cfg(test)]
    pub fn active_symbols(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.symbol.is_some())
            .count()
    }

    #[cfg(test)]
    pub fn equations(&self) -> usize {
        self.rows.len()
    }

    /// 仅统计载荷分配，固定槽位和行元数据单独存储。
    #[cfg(test)]
    pub fn cached_bytes(&self) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| slot.symbol.as_ref())
            .map(|symbol| symbol.data.capacity())
            .chain(self.rows.iter().map(|row| row.data.capacity()))
            .sum()
    }

    fn discard_slot(&mut self, slot: usize) {
        // 某列对应的符号若已被逐出且值未知，仅清空该列会改变方程，得到错误的恢复结果。
        self.rows.retain(|row| row.coefficients[slot] == 0);
        if self.slots[slot]
            .symbol
            .as_ref()
            .is_some_and(|symbol| !symbol.original)
        {
            self.derived_symbols -= 1;
        }
        self.slots[slot] = Slot::default();
    }

    fn advance(&mut self, id: u64) -> bool {
        let previous = self.highest;
        if let Some(highest) = self.highest {
            if id < highest.saturating_sub((RECEIVE_WINDOW - 1) as u64) {
                return false;
            }
            if id <= highest {
                return true;
            }
        }
        self.highest = Some(id);
        let Some(previous) = previous else {
            return true;
        };
        let minimum = id.saturating_sub((RECEIVE_WINDOW - 1) as u64);
        // 推进满一圈时遍历所有环形槽位，较短的推进只访问高水位越过的槽位。
        for offset in 0..(id - previous).min(RECEIVE_WINDOW as u64) {
            let slot = (previous + 1 + offset) as usize % RECEIVE_WINDOW;
            if self.slots[slot].id.is_some_and(|old| old < minimum) {
                self.discard_slot(slot);
            }
        }
        true
    }

    fn slot(&mut self, id: u64, now: Instant) -> Option<usize> {
        if !self.advance(id) {
            return None;
        }
        let index = id as usize % RECEIVE_WINDOW;
        if self.slots[index].id != Some(id) {
            self.discard_slot(index);
            self.slots[index].id = Some(id);
            self.slots[index].first = Some(now);
            self.note_deadline(now + RECOVERY_LIFETIME);
        }
        (!self.slots[index].expired).then_some(index)
    }

    fn invalid_equations(&mut self) {
        self.rows.clear();
        // 方程损坏后，原始源符号仍然有效；由方程推导出的值则可能受到同一损坏输入的影响。
        for slot in &mut self.slots {
            if slot.symbol.as_ref().is_some_and(|symbol| !symbol.original) {
                slot.symbol = None;
            }
        }
        self.derived_symbols = 0;
        self.pending_recovered = false;
    }

    pub fn source(&mut self, id: u64, peer: &[u8], now: Instant) {
        self.expire(now);
        if peer.len() > u16::MAX as usize
            || peer.len() + 2 > self.max_symbol_len
            || !wire::eligible_peer(peer)
        {
            return;
        }
        let Some(slot) = self.slot(id, now) else {
            return;
        };
        if let Some(symbol) = &mut self.slots[slot].symbol {
            if symbol.data[2..] == *peer {
                if !symbol.original {
                    self.derived_symbols -= 1;
                }
                symbol.original = true;
                symbol.pending = false;
                return;
            }
            let original = symbol.original;
            self.invalid_equations();
            if original {
                // 冲突的原始符号使该标识不可再用，保留失效标记以免后续方程将其重新引入。
                self.slots[slot].symbol = None;
                self.slots[slot].expired = true;
                return;
            }
        }
        let mut data = Vec::with_capacity(peer.len() + 2);
        data.extend_from_slice(&(peer.len() as u16).to_le_bytes());
        data.extend_from_slice(peer);
        self.slots[slot].symbol = Some(Symbol {
            data,
            original: true,
            pending: false,
        });
        if self.substitute(slot).and_then(|()| self.recover()).is_err() {
            self.invalid_equations();
        }
    }

    pub fn repair(&mut self, first: u64, count: usize, repair: u32, data: &[u8], now: Instant) {
        self.expire(now);
        if count == 0
            || count > WINDOW
            || data.len() < PEER_MANAGER_HEADER_SIZE + 2
            || data.len() > self.max_symbol_len
        {
            return;
        }
        let Some(last) = first.checked_add((count - 1) as u64) else {
            return;
        };
        if !self.advance(last)
            || self
                .highest
                .is_some_and(|highest| first < highest.saturating_sub((RECEIVE_WINDOW - 1) as u64))
        {
            return;
        }
        // 含有过期证据的窗口不能重新启动旧恢复过程；交付去重记录的寿命长于这些解码槽位。
        let mut all_original = self.rows.is_empty() && self.derived_symbols == 0;
        for id in first..=last {
            let Some(slot_idx) = self.slot(id, now) else {
                return;
            };
            if all_original
                && !self.slots[slot_idx]
                    .symbol
                    .as_ref()
                    .is_some_and(|s| s.original)
            {
                all_original = false;
            }
        }
        // 0% 丢包快路径：窗口内源符号已全部由原始包填满且无待解方程时，修复帧完全冗余。
        if all_original {
            return;
        }
        let mut row = Row {
            coefficients: [0; RECEIVE_WINDOW],
            data: data.to_vec(),
            first: now,
        };
        for (index, id) in (first..=last).enumerate() {
            let slot = id as usize % RECEIVE_WINDOW;
            let factor = coefficient(repair, index);
            row.first = row.first.min(
                self.slots[slot]
                    .first
                    .expect("active slot records first timestamp"),
            );
            if let Some(symbol) = &self.slots[slot].symbol {
                row.add_data(factor, &symbol.data);
            } else {
                row.coefficients[slot] = factor;
            }
        }
        if self.insert(row).and_then(|()| self.recover()).is_err() {
            self.invalid_equations();
        }
    }

    fn insert(&mut self, mut row: Row) -> Result<(), ()> {
        for existing in &self.rows {
            let pivot = existing
                .pivot()
                .expect("stored FEC equation rows always have a pivot");
            let factor = row.coefficients[pivot];
            if factor != 0 {
                row.add_row(factor, existing);
            }
        }
        let Some(pivot) = row.pivot() else {
            return if row.data.iter().any(|&value| value != 0) {
                Err(())
            } else {
                Ok(())
            };
        };
        // 重放的修复帧可能早于其引用的所有槽位，消元和恢复会将它的过期时间传递给其他行和槽位。
        self.note_deadline(row.first + RECOVERY_LIFETIME);
        row.normalize(pivot);
        for existing in &mut self.rows {
            let factor = existing.coefficients[pivot];
            if factor != 0 {
                existing.add_row(factor, &row);
            }
        }
        if self.rows.len() == EQUATION_LIMIT {
            let oldest = self
                .rows
                .iter()
                .enumerate()
                .min_by_key(|(_, row)| row.first)
                .expect("rows is non-empty when at EQUATION_LIMIT")
                .0;
            self.rows.remove(oldest);
        }
        let index = self
            .rows
            .binary_search_by_key(&pivot, |row| {
                row.pivot()
                    .expect("stored FEC equation rows always have a pivot")
            })
            .unwrap_err();
        self.rows.insert(index, row);
        Ok(())
    }

    fn substitute(&mut self, slot: usize) -> Result<(), ()> {
        if self.rows.iter().all(|row| row.coefficients[slot] == 0) {
            return Ok(());
        }
        // 仅移出与当前列有关的方程行代入并重新插入，其余无关行保持已约简状态不变。
        let mut affected = Vec::new();
        let mut write = 0;
        for read in 0..self.rows.len() {
            if self.rows[read].coefficients[slot] != 0 {
                let row = std::mem::replace(
                    &mut self.rows[read],
                    Row {
                        coefficients: [0; RECEIVE_WINDOW],
                        data: Vec::new(),
                        first: Instant::now(),
                    },
                );
                affected.push(row);
            } else {
                if write != read {
                    self.rows.swap(write, read);
                }
                write += 1;
            }
        }
        self.rows.truncate(write);

        for mut row in affected {
            let factor = row.coefficients[slot];
            row.add_data(
                factor,
                &self.slots[slot]
                    .symbol
                    .as_ref()
                    .expect("substitute called only after installing slot symbol")
                    .data,
            );
            row.first = row.first.min(
                self.slots[slot]
                    .first
                    .expect("active slot records first timestamp"),
            );
            row.coefficients[slot] = 0;
            self.insert(row)?;
        }
        Ok(())
    }

    fn recover(&mut self) -> Result<(), ()> {
        // 各行已按所有主元约简，单元素行对应的列在其他行中均为零，无需递归求解。
        let mut index = 0;
        while index < self.rows.len() {
            let pivot = self.rows[index]
                .pivot()
                .expect("stored FEC equation rows always have a pivot");
            if self.rows[index]
                .coefficients
                .iter()
                .filter(|&&value| value != 0)
                .count()
                != 1
            {
                index += 1;
                continue;
            }
            let mut row = self.rows.remove(index);
            let len = peer_length(&row.data).ok_or(())?;
            row.data.truncate(len + 2);
            self.slots[pivot].first = Some(
                row.first.min(
                    self.slots[pivot]
                        .first
                        .expect("active slot records first timestamp"),
                ),
            );
            self.slots[pivot].symbol = Some(Symbol {
                data: row.data,
                original: false,
                pending: true,
            });
            self.derived_symbols += 1;
            self.pending_recovered = true;
        }
        Ok(())
    }

    /// 返回借用缓存的节点包字节，交付下游时只需复制该包。
    pub fn take_recovered(&mut self) -> Option<(u64, &[u8], Instant)> {
        if !self.pending_recovered {
            return None;
        }
        for slot in &mut self.slots {
            let Some(symbol) = &mut slot.symbol else {
                continue;
            };
            if symbol.pending {
                symbol.pending = false;
                return Some((
                    slot.id.expect("slot with symbol always has an id"),
                    &symbol.data[2..],
                    slot.first
                        .expect("slot with symbol always records first timestamp"),
                ));
            }
        }
        // 删除、过期或重复输入后，提示值可能暂时保守地保持为真。
        self.pending_recovered = false;
        None
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.next_expiry
    }

    fn note_deadline(&mut self, at: Instant) {
        self.next_expiry = Some(self.next_expiry.unwrap_or(at).min(at));
    }

    pub fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_none_or(|at| now < at) {
            return;
        }
        self.next_expiry = None;
        self.rows.retain(|row| row.first + RECOVERY_LIFETIME > now);
        for index in 0..RECEIVE_WINDOW {
            let slot = &mut self.slots[index];
            let Some(first) = slot.first else { continue };
            if slot.expired {
                continue;
            }
            let at = first + RECOVERY_LIFETIME;
            if at <= now {
                self.rows.retain(|row| row.coefficients[index] == 0);
                if slot.symbol.as_ref().is_some_and(|symbol| !symbol.original) {
                    self.derived_symbols -= 1;
                }
                slot.symbol = None;
                slot.expired = true;
            } else {
                self.note_deadline(at);
            }
        }
        if let Some(oldest) = self.rows.iter().map(|row| row.first).min() {
            self.note_deadline(oldest + RECOVERY_LIFETIME);
        }
    }
}

fn peer_length(symbol: &[u8]) -> Option<usize> {
    if symbol.len() < PEER_MANAGER_HEADER_SIZE + 2 {
        return None;
    }
    let (len_bytes, _) = symbol.split_first_chunk::<2>()?;
    let len = u16::from_le_bytes(*len_bytes) as usize;
    if len < PEER_MANAGER_HEADER_SIZE
        || len + 2 > symbol.len()
        || !wire::eligible_peer(&symbol[2..2 + len])
        || symbol[2 + len..].iter().any(|&value| value != 0)
    {
        return None;
    }
    Some(len)
}

#[cfg(test)]
mod tests;
