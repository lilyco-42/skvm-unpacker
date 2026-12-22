//! Static inspection and extraction of SkVM-protected ELF binaries.

use object::{Object, ObjectSection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmSection {
    pub name: String,
    pub address: String,
    pub size: u64,
    pub file_offset: Option<String>,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmThunk {
    pub section: String,
    pub stub_address: String,
    pub dispatcher: Option<String>,
    pub vm_index: Option<u32>,
    pub table_address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmThunkGroup {
    pub section: String,
    pub branch_count: usize,
    pub vm_thunks: usize,
    pub non_vm_thunks: usize,
    pub table_address: String,
    pub vm_index_min: u32,
    pub vm_index_max: u32,
    pub sample: Option<SkvmThunk>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmBytecode {
    pub table_address: String,
    pub rva: String,
    pub encoded_len: u64,
    pub encrypted: bool,
    pub sha256: String,
    pub seed: String,
    pub register_mask: u32,
    pub decrypted_sha256: String,
    pub low_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmReport {
    pub file: String,
    pub vm_sections: Vec<SkvmSection>,
    pub thunk_groups: Vec<SkvmThunkGroup>,
    pub tables: Vec<SkvmBytecode>,
    pub bytecode: Option<SkvmBytecode>,
    pub strings: Vec<String>,
    pub extracted: Vec<String>,
}

struct ElfView<'a> {
    sections: Vec<(String, u64, u64, &'a [u8])>,
}

impl<'a> ElfView<'a> {
    fn contains_vm_name(name: &str) -> bool {
        name.starts_with(".skvmp") || (name.starts_with(".s") && name.ends_with(".x"))
    }

    fn read_at(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        for (_, base, size, data) in &self.sections {
            let end = base.saturating_add(*size);
            if address >= *base && address.saturating_add(len as u64) <= end {
                let off = (address - base) as usize;
                return data.get(off..off + len);
            }
        }
        None
    }

    fn read_u64(&self, address: u64) -> Option<u64> {
        self.read_at(address, 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decode an AArch64 `B` instruction at `pc` to its absolute target.
fn decode_b(pc: u64, insn: u32) -> Option<u64> {
    if insn & 0xfc00_0000 != 0x1400_0000 {
        return None;
    }
    let imm = ((insn & 0x03ff_ffff) as i32) << 6 >> 4;
    Some(pc.wrapping_add(imm as i64 as u64))
}

/// Decode an AArch64 `ADR` instruction at `pc` to its absolute target.
fn decode_adr(pc: u64, insn: u32) -> Option<u64> {
    if insn & 0x9f00_0000 != 0x1000_0000 {
        return None;
    }
    let immlo = (insn >> 29) & 0x3;
    let immhi = (insn >> 5) & 0x7ffff;
    let imm = (((immhi << 2) | immlo) as i32) << 11 >> 11;
    Some(pc.wrapping_add(imm as i64 as u64))
}

fn movz_w17_imm(insn: u32) -> Option<u32> {
    if insn & 0xffe0_001f == 0x5280_0011 {
        Some((insn >> 5) & 0xffff)
    } else {
        None
    }
}

fn movk_w17_imm(insn: u32) -> Option<u32> {
    if insn & 0xffe0_001f == 0x72a0_0011 {
        Some((insn >> 5) & 0xffff)
    } else {
        None
    }
}

fn parse_stub(view: &ElfView<'_>, stub: u64) -> Option<(u32, u64, u64)> {
    let insns = view.read_at(stub, 24)?;
    let words: Vec<u32> = insns
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    if words.len() < 6 || words[0] != 0xd110_03ff || words[1] != 0xa908_47f0 {
        return None;
    }
    let low = movz_w17_imm(words[3])?;
    let high = movk_w17_imm(words[4]).unwrap_or(0);
    let index = low | (high << 16);
    let table = decode_adr(stub + 8, words[2])?;
    let dispatcher = decode_b(stub + 20, words[5])?;
    Some((index, table, dispatcher))
}

fn splitmix_finalize(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

fn derive_seed(rva: u64, encoded_len: u64, integrity_key: u64) -> u64 {
    const C1: u64 = 0xbf58_476d_1ce4_e5b9;
    const C2: u64 = 0x94d0_49bb_1331_11eb;
    let mut a = rva ^ (rva >> 30);
    a = a.wrapping_mul(C1);
    let mut b = encoded_len ^ 0x6675_6e63_7469_6f6e;
    b ^= b >> 30;
    b = b.wrapping_mul(C1);
    a ^= a >> 27;
    a = a.wrapping_mul(C2);
    b ^= b >> 27;
    b = b.wrapping_mul(C2);
    let t = a ^ b;
    let hash = (b ^ (t >> 31)) ^ a;
    if hash == integrity_key {
        0xa076_1d64_78bd_642f
    } else {
        splitmix_finalize(integrity_key ^ hash)
    }
}

fn decrypt_stream(bytes: &[u8], rva: u64, seed: u64) -> Vec<u8> {
    const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(bytes.len());
    for (i, &byte) in bytes.iter().enumerate() {
        let pos = rva + i as u64;
        let block = pos >> 3;
        let hash = splitmix_finalize(seed.wrapping_add(block.wrapping_mul(GAMMA)));
        let key = ((hash >> ((pos & 7) * 8)) & 0xff) as u8;
        out.push(byte ^ key);
    }
    out
}

fn vm_integrity_key(view: &ElfView<'_>) -> Option<u64> {
    const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
    let raw = view.read_at(0x00d3_a760, 32)?;
    let a = u64::from_le_bytes(raw[0..8].try_into().ok()?);
    let b = u64::from_le_bytes(raw[8..16].try_into().ok()?);
    let c = u64::from_le_bytes(raw[16..24].try_into().ok()?);
    let d = u64::from_le_bytes(raw[24..32].try_into().ok()?);
    let x = splitmix_finalize(a);
    let x = splitmix_finalize(x ^ b ^ GAMMA);
    let x = splitmix_finalize(x ^ c ^ GAMMA.wrapping_mul(2));
    let x = x ^ GAMMA.wrapping_mul(3);
    Some(if x == d {
        0xd6e8_feb8_6659_fd93
    } else {
        splitmix_finalize(x ^ d)
    })
}

fn table_for(view: &ElfView<'_>, table_address: u64, integrity_key: u64) -> Option<SkvmBytecode> {
    let rva = view.read_u64(table_address)?;
    let encoded_len = view.read_u64(table_address + 8)?;
    let bytes = view.read_at(rva, encoded_len as usize)?;
    let non_printable = bytes
        .iter()
        .filter(|b| !b.is_ascii_graphic() && !b.is_ascii_whitespace())
        .count();
    let seed = derive_seed(rva, encoded_len, integrity_key);
    let register_mask = ((seed >> 37) % 31 + 1) as u32;
    let decrypted = decrypt_stream(bytes, rva, seed);
    let low_bytes = decrypted.iter().filter(|b| **b <= 0x1f).count();
    Some(SkvmBytecode {
        table_address: format!("{table_address:#x}"),
        rva: format!("{rva:#x}"),
        encoded_len,
        encrypted: non_printable * 4 > bytes.len(),
        sha256: sha256_hex(bytes),
        seed: format!("{seed:#x}"),
        register_mask,
        decrypted_sha256: sha256_hex(&decrypted),
        low_bytes,
    })
}

pub fn inspect_skvm(path: &str, extract_dir: Option<&str>) -> Result<SkvmReport, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    let file = object::File::parse(&*raw).map_err(|e| format!("failed to parse ELF: {e}"))?;

    let mut view_sections = Vec::new();
    let mut vm_sections = Vec::new();
    for sec in file.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let data = sec.data().unwrap_or(&[]);
        let addr = sec.address();
        let size = sec.size();
        view_sections.push((name.clone(), addr, size, data));
        if ElfView::contains_vm_name(&name) {
            vm_sections.push(SkvmSection {
                name: name.clone(),
                address: format!("{addr:#x}"),
                size,
                file_offset: sec.file_range().map(|(off, _)| format!("{off:#x}")),
                sha256: sha256_hex(data),
            });
        }
    }
    let view = ElfView {
        sections: view_sections,
    };

    let mut thunk_groups = Vec::new();
    let mut table_addresses: Vec<u64> = Vec::new();
    for (name, addr, _, data) in &view.sections {
        if !name.starts_with(".skvmp.fn.v1.") {
            continue;
        }
        let mut branch_count = 0usize;
        let mut vm_thunks = 0usize;
        let mut vm_index_min = u32::MAX;
        let mut vm_index_max = 0u32;
        let mut group_tables: Vec<u64> = Vec::new();
        let mut sample = None;
        for (i, chunk) in data.chunks_exact(4).enumerate() {
            let pc = addr + (i * 4) as u64;
            let insn = u32::from_le_bytes(chunk.try_into().unwrap());
            let Some(stub) = decode_b(pc, insn) else {
                continue;
            };
            branch_count += 1;
            let Some((index, table, dispatcher)) = parse_stub(&view, stub) else {
                continue;
            };
            vm_thunks += 1;
            vm_index_min = vm_index_min.min(index);
            vm_index_max = vm_index_max.max(index);
            if !group_tables.contains(&table) {
                group_tables.push(table);
            }
            if !table_addresses.contains(&table) {
                table_addresses.push(table);
            }
            if sample.is_none() {
                sample = Some(SkvmThunk {
                    section: name.clone(),
                    stub_address: format!("{stub:#x}"),
                    dispatcher: Some(format!("{dispatcher:#x}")),
                    vm_index: Some(index),
                    table_address: Some(format!("{table:#x}")),
                });
            }
        }
        thunk_groups.push(SkvmThunkGroup {
            section: name.clone(),
            branch_count,
            vm_thunks,
            non_vm_thunks: branch_count - vm_thunks,
            table_address: group_tables
                .first()
                .map(|t| format!("{t:#x}"))
                .unwrap_or_default(),
            vm_index_min: if vm_thunks == 0 { 0 } else { vm_index_min },
            vm_index_max,
            sample,
        });
    }

    let integrity_key = vm_integrity_key(&view).unwrap_or(0);
    let tables: Vec<SkvmBytecode> = table_addresses
        .iter()
        .filter_map(|addr| table_for(&view, *addr, integrity_key))
        .collect();
    let bytecode = tables.first().cloned();

    let mut strings = Vec::new();
    for (name, _, _, data) in &view.sections {
        if name != ".skvmp.text" {
            continue;
        }
        for needle in ["SKVMSTR1", "/proc/self/auxv", "frida", "SKVM"] {
            if data.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                strings.push(needle.to_string());
            }
        }
    }

    let mut extracted = Vec::new();
    if let Some(dir) = extract_dir {
        fs::create_dir_all(dir).map_err(|e| format!("failed to create {dir}: {e}"))?;
        for (name, addr, _, data) in &view.sections {
            if !ElfView::contains_vm_name(name) {
                continue;
            }
            let file_name = format!("{}.{addr:#x}.bin", name.trim_start_matches('.'));
            let out = Path::new(dir).join(&file_name);
            fs::write(&out, data).map_err(|e| format!("failed to write {}: {e}", out.display()))?;
            extracted.push(out.to_string_lossy().into_owned());
        }
        for table in &tables {
            let rva = u64::from_str_radix(table.rva.trim_start_matches("0x"), 16)
                .map_err(|e| format!("invalid rva {}: {e}", table.rva))?;
            if let Some(bytes) = view.read_at(rva, table.encoded_len as usize) {
                let out = Path::new(dir).join(format!(
                    "skvm-bytecode-{}.bin",
                    table.rva.trim_start_matches("0x")
                ));
                fs::write(&out, bytes)
                    .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
                extracted.push(out.to_string_lossy().into_owned());
                let seed = derive_seed(rva, table.encoded_len, integrity_key);
                let decrypted = decrypt_stream(bytes, rva, seed);
                let out = Path::new(dir).join(format!(
                    "skvm-decrypted-{}.bin",
                    table.rva.trim_start_matches("0x")
                ));
                fs::write(&out, &decrypted)
                    .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
                extracted.push(out.to_string_lossy().into_owned());
            }
        }
    }

    Ok(SkvmReport {
        file: path.to_string(),
        vm_sections,
        thunk_groups,
        tables,
        bytecode,
        strings,
        extracted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_known_branch_and_adr() {
        assert_eq!(decode_b(0xd87aac, 0x17ffff79), Some(0xd87890));
        assert_eq!(decode_adr(0xd87aa0, 0x10ffff50), Some(0xd87a88));
        assert_eq!(decode_adr(0xd87ab8, 0x10fffe90), Some(0xd87a88));
        assert!(decode_b(0xd87aac, 0x0000_0000).is_none());
    }

    #[test]
    fn decodes_w17_index() {
        assert_eq!(movz_w17_imm(0x5280f671), Some(0x7b3));
        assert_eq!(movk_w17_imm(0x72a00011), Some(0));
        assert_eq!(movz_w17_imm(0x5280f711), Some(0x7b8));
    }

    #[test]
    fn derives_stream_seed_for_sy_tables() {
        let key = 0xabee_f012_b757_1f76;
        assert_eq!(derive_seed(0xd3bd70, 33483, key), 0x55a8_921f_1055_738d);
        assert_eq!(derive_seed(0xd44044, 61849, key), 0x4e91_0a3b_7e13_8d85);
        let dec = decrypt_stream(&[0x00; 8], 0xd3bd70, 0x55a8_921f_1055_738d);
        assert_eq!(dec.len(), 8);
        let seed: u64 = 0x55a8_921f_1055_738d;
        assert_eq!(((seed >> 37) % 31 + 1) as u32, 13);
    }
}
