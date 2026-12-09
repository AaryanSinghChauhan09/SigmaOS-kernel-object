//! Kernel object model: ELF symbol-table extraction (`nm`-style),
//! `modinfo` key=value output parsing, and module-alias/modalias
//! matching helpers for kernel modules and vmlinux objects.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

// ---------- ELF parsing (64-bit LE, the common kmod case) ----------

/// ELF header fields we need.
#[derive(Debug, Clone)]
pub struct ElfHeader {
    pub is_64: bool,
    pub little_endian: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub section_count: u16,
    pub section_str_idx: u16,
}

#[derive(Debug, Clone)]
pub struct ElfSection {
    pub name: String,
    pub sh_type: u32,
    /// Section type SHT_SYMTAB / SHT_DYNSYM.
    pub is_symtab: bool,
}

#[derive(Debug, Clone)]
pub struct ElfSymbol {
    pub name: String,
    /// st_info type nibble (STT_FUNC=2, STT_OBJECT=1, STT_NOTYPE=0).
    pub sym_type: u8,
    /// st_info bind nibble (STB_GLOBAL=1, STB_WEAK=2, STB_LOCAL=0).
    pub bind: u8,
    /// st_shndx: 0=undef, SHN_ABS=0xFFF1, SHN_COMMON=0xFFF2.
    pub section: u16,
    pub value: u64,
    pub size: u64,
}

/// ELF constants.
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_DYNSYM: u32 = 11;
pub const SHN_UNDEF: u16 = 0;
pub const SHN_ABS: u16 = 0xFFF1;
pub const SHN_COMMON: u16 = 0xFFF2;

const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;
const STT_FILE: u8 = 4;

/// Parse an ELF file image: header, section headers, symbol tables.
/// Supports ELFCLASS64/32, LE/BE.
pub fn parse_elf(data: &[u8]) -> Result<ElfImage, ElfError> {
    if data.len() < 16 || &data[0..4] != b"\x7FELF" {
        return Err(ElfError::NotElf);
    }
    let is_64 = data[4] == 2;
    let little = data[5] == 1;
    if !is_64 && data[4] != 1 {
        return Err(ElfError::BadClass(data[4]));
    }
    if data[5] != 1 && data[5] != 2 {
        return Err(ElfError::BadEndian(data[5]));
    }
    let rd16 = |off: usize| -> u16 {
        if little {
            u16::from_le_bytes([data[off], data[off + 1]])
        } else {
            u16::from_be_bytes([data[off], data[off + 1]])
        }
    };
    let rd32 = |off: usize| -> u32 {
        if little {
            u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
        } else {
            u32::from_be_bytes(data[off..off + 4].try_into().unwrap())
        }
    };
    let rd64 = |off: usize| -> u64 {
        if little {
            u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
        } else {
            u64::from_be_bytes(data[off..off + 8].try_into().unwrap())
        }
    };
    let hdr = if is_64 {
        if data.len() < 64 {
            return Err(ElfError::Truncated("ehdr64"));
        }
        ElfHeader {
            is_64: true,
            little_endian: little,
            e_type: rd16(16),
            e_machine: rd16(18),
            section_count: rd16(60),
            section_str_idx: rd16(62),
        }
    } else {
        if data.len() < 52 {
            return Err(ElfError::Truncated("ehdr32"));
        }
        ElfHeader {
            is_64: false,
            little_endian: little,
            e_type: rd16(16),
            e_machine: rd16(18),
            section_count: rd16(48),
            section_str_idx: rd16(50),
        }
    };
    // section header offset/entry size
    let (shoff, shentsize, shnum, shstrndx) = if is_64 {
        (
            rd64(40),
            rd16(58) as usize,
            hdr.section_count as usize,
            hdr.section_str_idx as usize,
        )
    } else {
        (
            rd32(32) as u64,
            rd16(46) as usize,
            hdr.section_count as usize,
            hdr.section_str_idx as usize,
        )
    };
    if shoff == 0 || shnum == 0 {
        return Ok(ElfImage {
            header: hdr,
            sections: Vec::new(),
            symbols: Vec::new(),
        });
    }
    // read section headers minimally: name-off, type, offset, size, link, entsize
    let mut sections = Vec::new();
    let mut raw_secs = Vec::new();
    for i in 0..shnum {
        let base = shoff as usize + i * shentsize;
        if base + shentsize > data.len() {
            break;
        }
        let (name_off, sh_type, sh_offset, sh_size, sh_link, sh_entsize) = if is_64 {
            (
                rd32(base),
                rd32(base + 4),
                rd64(base + 24),
                rd64(base + 32),
                rd32(base + 40),
                rd64(base + 56),
            )
        } else {
            (
                rd32(base),
                rd32(base + 4),
                rd32(base + 16) as u64,
                rd32(base + 20) as u64,
                rd32(base + 24),
                rd32(base + 36) as u64,
            )
        };
        raw_secs.push((name_off, sh_type, sh_offset, sh_size, sh_link, sh_entsize));
        sections.push(ElfSection {
            name: String::new(), // filled after strtab
            sh_type,
            is_symtab: sh_type == SHT_SYMTAB || sh_type == SHT_DYNSYM,
        });
    }
    // resolve section names via shstrtab
    if shstrndx < raw_secs.len() {
        let (_, _, stroff, strsize, _, _) = raw_secs[shstrndx];
        let stab = &data[stroff as usize..(stroff + strsize) as usize];
        for (i, (name_off, _, _, _, _, _)) in raw_secs.iter().enumerate() {
            let no = *name_off as usize;
            let end = stab[no..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| no + p)
                .unwrap_or(no);
            sections[i].name = String::from_utf8_lossy(&stab[no..end]).to_string();
        }
    }
    // parse symbol tables
    let mut symbols = Vec::new();
    for &(_, sh_type, sh_offset, sh_size, sh_link, sh_entsize) in raw_secs.iter() {
        if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
            continue;
        }
        // linked string table = section sh_link
        let str_off = raw_secs.get(sh_link as usize).map(|s| s.2).unwrap_or(0);
        let str_size = raw_secs.get(sh_link as usize).map(|s| s.3).unwrap_or(0);
        let strtab = &data[str_off as usize..(str_off + str_size) as usize];
        let ent = if sh_entsize > 0 {
            sh_entsize
        } else if is_64 {
            24
        } else {
            16
        };
        let count = (sh_size / ent) as usize;
        for n in 0..count {
            let off = sh_offset as usize + n * ent as usize;
            if off + ent as usize > data.len() {
                break;
            }
            let (name_off, info, other_shndx, value, size) = if is_64 {
                (
                    rd32(off),
                    data[off + 4],
                    rd16(off + 6),
                    rd64(off + 8),
                    rd64(off + 16),
                )
            } else {
                (
                    rd32(off),
                    data[off + 12],
                    rd16(off + 14),
                    rd32(off + 4) as u64,
                    rd32(off + 8) as u64,
                )
            };
            let no = name_off as usize;
            if no >= strtab.len() {
                continue;
            }
            let end = strtab[no..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| no + p)
                .unwrap_or(no);
            let name = String::from_utf8_lossy(&strtab[no..end]).to_string();
            symbols.push(ElfSymbol {
                name,
                bind: info >> 4,
                sym_type: info & 0xF,
                section: other_shndx,
                value,
                size,
            });
        }
    }
    Ok(ElfImage {
        header: hdr,
        sections,
        symbols,
    })
}

#[derive(Debug, Clone)]
pub struct ElfImage {
    pub header: ElfHeader,
    pub sections: Vec<ElfSection>,
    pub symbols: Vec<ElfSymbol>,
}

impl ElfImage {
    /// Symbols of a given STT type (FUNC/OBJECT/...).
    pub fn symbols_of_type(&self, t: u8) -> Vec<&ElfSymbol> {
        self.symbols.iter().filter(|s| s.sym_type == t).collect()
    }

    /// Defined (non-undef) symbols.
    pub fn defined(&self) -> Vec<&ElfSymbol> {
        self.symbols
            .iter()
            .filter(|s| s.section != SHN_UNDEF && !s.name.is_empty())
            .collect()
    }

    /// `nm`-style demangled-ish listing: "addr type name".
    pub fn nm_lines(&self) -> Vec<String> {
        self.symbols
            .iter()
            .filter(|s| !s.name.is_empty() && s.sym_type != STT_SECTION && s.sym_type != STT_FILE)
            .map(|s| {
                let t = match s.sym_type {
                    STT_FUNC => "T",
                    STT_OBJECT => "D",
                    STT_NOTYPE => "U",
                    _ => "?",
                };
                let addr = if s.section == SHN_UNDEF { 0 } else { s.value };
                format!("{addr:016x} {t} {}", s.name)
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ElfError {
    NotElf,
    BadClass(u8),
    BadEndian(u8),
    Truncated(&'static str),
}

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotElf => write!(f, "not an ELF file"),
            Self::BadClass(c) => write!(f, "bad ELF class {c}"),
            Self::BadEndian(e) => write!(f, "bad ELF endianness {e}"),
            Self::Truncated(w) => write!(f, "truncated {w}"),
        }
    }
}
impl std::error::Error for ElfError {}

// ---------- modinfo ----------

/// Parsed `modinfo` output for a kernel module.
#[derive(Debug, Clone, Default)]
pub struct ModInfo {
    pub filename: Option<String>,
    pub license: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub alias: Vec<String>,
    pub depends: Vec<String>,
    pub retpoline: Option<String>,
    pub intree: Option<String>,
    pub vermagic: Option<String>,
    pub name: Option<String>,
    pub srcversion: Option<String>,
    pub parm: Vec<(String, String)>,
    /// Unknown keys preserved.
    pub extra: BTreeMap<String, String>,
}

/// Parse `modinfo` output (key: value lines).
pub fn parse_modinfo(text: &str) -> ModInfo {
    let mut m = ModInfo::default();
    for raw in text.lines() {
        let line = raw.trim();
        let Some(colon) = line.find(':') else {
            continue;
        };
        let key = line[..colon].trim().to_lowercase();
        let val = line[colon + 1..].trim().to_string();
        match key.as_str() {
            "filename" => m.filename = Some(val),
            "license" => m.license = Some(val),
            "description" => m.description = Some(val),
            "author" => m.author = Some(val),
            "alias" => m.alias.push(val),
            "depends" => {
                m.depends = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "retpoline" => m.retpoline = Some(val),
            "intree" => m.intree = Some(val),
            "vermagic" => m.vermagic = Some(val),
            "name" => m.name = Some(val),
            "srcversion" => m.srcversion = Some(val),
            "parm" => {
                // parm: name:type — type desc
                let (k, rest) = val.split_once(':').unwrap_or((&val, ""));
                m.parm.push((k.trim().to_string(), rest.trim().to_string()));
            }
            other => {
                m.extra.insert(other.to_string(), val);
            }
        }
    }
    m
}

// ---------- modalias matching ----------

/// Match a modalias pattern (from modules.alias) against a device
/// modalias string. Supports `*` wildcard only (kernel modalias
/// semantics: `*` matches any sequence).
pub fn modalias_match(pattern: &str, alias: &str) -> bool {
    // kernel modalias uses fnmatch-ish `*`; also trailing `-` in
    // pattern can act as implicit wildcard per libkmodalias.
    let pat = pattern.trim();
    let als = alias.trim();
    if pat == als {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return als.starts_with(prefix);
    }
    if let Some(prefix) = pat.strip_suffix('-') {
        return als.starts_with(prefix);
    }
    if pat.contains('*') {
        return glob_match(pat, als);
    }
    false
}

fn glob_match(pat: &str, s: &str) -> bool {
    // iterative wildcard match supporting '*'
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if star_p != usize::MAX {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Resolve a device modalias to module names via an alias map
/// (alias-pattern -> module, as in modules.alias).
pub fn resolve_modalias<'a>(alias_map: &'a [(String, String)], device_alias: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    for (pat, module) in alias_map {
        if modalias_match(pat, device_alias) {
            out.push(module.as_str());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal ELF64-LE .ko with .symtab, .strtab, .shstrtab.
    fn build_test_elf() -> Vec<u8> {
        // Layout: ehdr(64) | shstrtab | strtab | symtab(2 syms) | shdrs(4)
        let mut d = vec![0u8; 64];
        d[0..4].copy_from_slice(b"\x7FELF");
        d[4] = 2; // 64-bit
        d[5] = 1; // LE
        d[6] = 1; // version
                  // e_type=1(REL) e_machine=62(x86-64)
        d[16..18].copy_from_slice(&1u16.to_le_bytes());
        d[18..20].copy_from_slice(&62u16.to_le_bytes());
        // e_shoff placeholder at 40
        // e_shentsize=64 at 58, e_shnum=4 at 60, e_shstrndx=3 at 62
        d[58..60].copy_from_slice(&64u16.to_le_bytes());
        d[60..62].copy_from_slice(&4u16.to_le_bytes());
        d[62..64].copy_from_slice(&3u16.to_le_bytes());

        let shstr = b"\0.symtab\0.strtab\0.shstrtab\0";
        let strtab = b"\0my_init\0my_exit\0";
        let shstr_off = 64usize;
        d.extend_from_slice(shstr);
        let str_off = d.len();
        d.extend_from_slice(strtab);
        let sym_off = (d.len() + 7) & !7;
        d.resize(sym_off, 0);
        // symtab: null sym + 2 syms (24 bytes each)
        d.extend_from_slice(&[0u8; 24]); // null
                                         // my_init: name_off=1, info=0x12 (GLOBAL|FUNC), shndx=1, value=0x1000, size=0x20
        d.extend_from_slice(&1u32.to_le_bytes());
        d.push(0x12);
        d.push(0);
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&0x1000u64.to_le_bytes());
        d.extend_from_slice(&0x20u64.to_le_bytes());
        // my_exit: name_off=9, info=0x12, shndx=1, value=0x1100, size=0x10
        d.extend_from_slice(&9u32.to_le_bytes());
        d.push(0x12);
        d.push(0);
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&0x1100u64.to_le_bytes());
        d.extend_from_slice(&0x10u64.to_le_bytes());
        let shoff = d.len();
        d.resize(shoff + 4 * 64, 0);
        // section headers: [0]=null, [1]=.symtab, [2]=.strtab, [3]=.shstrtab
        // helper to write shdr64 at index i
        let put = |i: usize,
                   name: u32,
                   ty: u32,
                   off: u64,
                   size: u64,
                   link: u32,
                   entsize: u64,
                   d: &mut Vec<u8>| {
            let b = shoff + i * 64;
            d[b..b + 4].copy_from_slice(&name.to_le_bytes());
            d[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
            // flags/info/link/align skipped mostly
            d[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
            d[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
            d[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
            d[b + 56..b + 64].copy_from_slice(&entsize.to_le_bytes());
        };
        // strtab name offset in shstr: "\0.symtab\0.strtab\0.shstrtab\0"
        // .symtab@1, .strtab@9, .shstrtab@17
        put(1, 1, SHT_SYMTAB, sym_off as u64, 72, 2, 24, &mut d);
        put(
            2,
            9,
            3, /*SHT_STRTAB*/
            str_off as u64,
            strtab.len() as u64,
            0,
            0,
            &mut d,
        );
        put(3, 17, 3, shstr_off as u64, shstr.len() as u64, 0, 0, &mut d);
        // e_shoff
        d[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        d
    }

    #[test]
    fn elf_symbol_parse() {
        let d = build_test_elf();
        let img = parse_elf(&d).unwrap();
        assert!(img.header.is_64);
        let names: Vec<&str> = img.symbols.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"my_init"));
        assert!(names.contains(&"my_exit"));
        let init = img.symbols.iter().find(|s| s.name == "my_init").unwrap();
        assert_eq!(init.sym_type, 2); // STT_FUNC
        assert_eq!(init.bind, 1); // STB_GLOBAL
        assert_eq!(init.value, 0x1000);
        let lines = img.nm_lines();
        assert!(lines.iter().any(|l| l.contains("my_init")));
    }

    #[test]
    fn elf_rejects_non_elf() {
        assert!(matches!(parse_elf(b"not elf"), Err(ElfError::NotElf)));
    }

    #[test]
    fn modinfo_parse() {
        let text = "\
filename: /lib/modules/6.1/kernel/drivers/net/e1000e/e1000e.ko.xz
license: GPL
alias: pci:v00008086d*sv*sd*bc*sc*i*
depends: firmware-class
parm: copybreak:Interrupt threshold
vermagic: 6.1.0 SMP mod_unload ";
        let m = parse_modinfo(text);
        assert_eq!(m.license.as_deref(), Some("GPL"));
        assert_eq!(m.depends, vec!["firmware-class".to_string()]);
        assert_eq!(m.alias.len(), 1);
        assert_eq!(m.parm[0].0, "copybreak");
        assert!(m.extra.is_empty() || !m.extra.contains_key("license"));
    }

    #[test]
    fn modalias_matching() {
        assert!(modalias_match(
            "pci:v00008086d*",
            "pci:v00008086d00010sv00008086sd0000bc0200sc00i00"
        ));
        assert!(!modalias_match("pci:v00008086d*", "usb:v1234p5678"));
        assert!(modalias_match("usb:v1234p*", "usb:v1234p5678d*"));
        let map = vec![
            ("pci:v00008086d*".to_string(), "e1000e".to_string()),
            ("usb:v1234p*".to_string(), "usbhid".to_string()),
        ];
        let hits = resolve_modalias(&map, "pci:v00008086d00010sv00008086sd0000bc0200sc00i00");
        assert_eq!(hits, vec!["e1000e"]);
    }
}
