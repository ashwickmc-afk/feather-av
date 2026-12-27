//! Built-in PE header heuristics over the captured file prefix.

use fcore::Verdict;

use crate::Match;

/// Number of leading file bytes captured for PE inspection.
pub const PE_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Smallest plausible `e_lfanew` (the PE header starts after the DOS header).
const MIN_LFANEW: u64 = 0x40;
/// Upper sanity bound for `e_lfanew`, independent of file size.
const MAX_LFANEW: u64 = 0x1000_0000;
/// Maximum number of section table entries inspected.
const MAX_SECTIONS: usize = 96;
/// COFF header size in bytes.
const COFF_BYTES: usize = 20;
/// Size of one section table entry.
const SECTION_BYTES: usize = 40;
/// Full PE32 optional header size: 96 fixed bytes plus 16 data directories.
const OPT32_SIZE: usize = 224;
/// Full PE32+ optional header size: 112 fixed bytes plus 16 data directories.
const OPT64_SIZE: usize = 240;
/// Offset of `AddressOfEntryPoint` inside either optional header.
const ENTRY_POINT_OFFSET: usize = 16;
/// IMAGE_FILE_MACHINE-independent optional header magic values.
const MAGIC_PE32: u16 = 0x10b;
const MAGIC_PE32_PLUS: u16 = 0x20b;
const MEM_EXECUTE: u32 = 0x2000_0000;
const MEM_WRITE: u32 = 0x8000_0000;

/// Section names associated with common packers and protectors.
const PACKER_NAMES: [&[u8]; 38] = [
    b"upx0",
    b"upx1",
    b"upx2",
    b".upx",
    b".aspack",
    b".adata",
    b".themida",
    b".winlice",
    b".vmp0",
    b".vmp1",
    b".petite",
    b".mpress1",
    b".mpress2",
    b".enigma1",
    b".enigma2",
    b".nsp0",
    b".nsp1",
    b".boom",
    b".ccg",
    b".packed",
    b"pec2",
    b"pec2to",
    b"pelocknt",
    b".perplex",
    b".charmve",
    b".pinaca",
    b".y0da",
    b".y0da1",
    b".y0da2",
    b".svkp",
    b".rlpack",
    b".obsidium",
    b".sforce3",
    b".mew",
    b".fsg!",
    b".shrink1",
    b".shrink2",
    b".shrink3",
];

#[derive(Debug, Default)]
struct Findings {
    invalid_headers: bool,
    headers_out_of_range: bool,
    no_sections: bool,
    too_many_sections: bool,
    packer_section: bool,
    wx_section: bool,
    invalid_section_name: bool,
    section_out_of_bounds: bool,
    overlapping_sections: bool,
    entry_outside_sections: bool,
    entry_outside_code: bool,
    entry_in_unbacked_section: bool,
}

impl Findings {
    fn labels(&self) -> Vec<&'static str> {
        let table = [
            (self.invalid_headers, "pe_invalid_headers"),
            (self.headers_out_of_range, "pe_headers_out_of_range"),
            (self.no_sections, "pe_no_sections"),
            (self.too_many_sections, "pe_too_many_sections"),
            (self.packer_section, "pe_packer_section"),
            (self.wx_section, "pe_wx_section"),
            (self.invalid_section_name, "pe_invalid_section_name"),
            (self.section_out_of_bounds, "pe_section_out_of_bounds"),
            (self.overlapping_sections, "pe_overlapping_sections"),
            (self.entry_outside_sections, "pe_entry_outside_sections"),
            (self.entry_outside_code, "pe_entry_outside_code"),
            (
                self.entry_in_unbacked_section,
                "pe_entry_in_unbacked_section",
            ),
        ];
        table
            .iter()
            .filter(|(set, _)| *set)
            .map(|(_, label)| *label)
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
struct Section {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeStatus {
    Available,
    Truncated,
    BeyondCapture,
}

/// Run the PE heuristics and return matches in the fixed label order.
pub(crate) fn analyze_pe(captured: &[u8], file_size: u64) -> Vec<Match> {
    findings(captured, file_size)
        .into_iter()
        .map(|label| Match {
            label: label.to_string(),
            verdict: Verdict::Suspicious,
        })
        .collect()
}

fn findings(captured: &[u8], file_size: u64) -> Vec<&'static str> {
    let data = clamp_to_file_size(captured, file_size);
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return Vec::new();
    }
    let Some(lfanew) = read_u32(data, 0x3C).map(u64::from) else {
        return Vec::new();
    };
    if !sane_lfanew(lfanew, file_size) {
        return Vec::new();
    }
    let Some(signature_end) = lfanew.checked_add(4) else {
        return Vec::new();
    };
    if signature_end > data.len() as u64 {
        return vec!["pe_headers_out_of_range"];
    }
    let Ok(offset) = usize::try_from(lfanew) else {
        return Vec::new();
    };
    if data.get(offset..offset.saturating_add(4)) != Some(b"PE\0\0".as_slice()) {
        return Vec::new();
    }
    let mut findings = Findings::default();
    inspect_headers(data, offset, file_size, &mut findings);
    findings.labels()
}

fn clamp_to_file_size(captured: &[u8], file_size: u64) -> &[u8] {
    let limit = usize::try_from(file_size).unwrap_or(usize::MAX);
    let length = captured.len().min(limit);
    match captured.get(..length) {
        Some(slice) => slice,
        None => captured,
    }
}

fn sane_lfanew(lfanew: u64, file_size: u64) -> bool {
    if !(MIN_LFANEW..=MAX_LFANEW).contains(&lfanew) {
        return false;
    }
    match lfanew.checked_add(4) {
        Some(end) => end <= file_size,
        None => false,
    }
}

fn range_status(data_len: usize, file_size: u64, end: u64) -> RangeStatus {
    if end <= data_len as u64 {
        RangeStatus::Available
    } else if end > file_size {
        RangeStatus::Truncated
    } else {
        RangeStatus::BeyondCapture
    }
}

fn note_range(status: RangeStatus, findings: &mut Findings) -> bool {
    match status {
        RangeStatus::Available => true,
        RangeStatus::Truncated => {
            findings.invalid_headers = true;
            false
        }
        RangeStatus::BeyondCapture => {
            findings.headers_out_of_range = true;
            false
        }
    }
}

fn inspect_headers(data: &[u8], lfanew: usize, file_size: u64, findings: &mut Findings) {
    let Some(coff_start) = lfanew.checked_add(4) else {
        findings.invalid_headers = true;
        return;
    };
    let Some(coff_end) = coff_start.checked_add(COFF_BYTES) else {
        findings.invalid_headers = true;
        return;
    };
    if !note_range(
        range_status(data.len(), file_size, coff_end as u64),
        findings,
    ) {
        return;
    }
    let Some(coff) = data.get(coff_start..coff_end) else {
        findings.invalid_headers = true;
        return;
    };
    let number_of_sections = read_u16(coff, 2).unwrap_or(0);
    let size_of_optional = read_u16(coff, 16).unwrap_or(0);
    findings.no_sections = number_of_sections == 0;
    findings.too_many_sections = usize::from(number_of_sections) > MAX_SECTIONS;

    let Some((entry_point, optional_end)) =
        inspect_optional(data, file_size, coff_end, size_of_optional, findings)
    else {
        return;
    };
    let Some(sections) = read_sections(data, file_size, optional_end, number_of_sections, findings)
    else {
        return;
    };
    inspect_sections(&sections, entry_point, file_size, findings);
}

fn inspect_optional(
    data: &[u8],
    file_size: u64,
    opt_start: usize,
    size_of_optional: u16,
    findings: &mut Findings,
) -> Option<(u32, usize)> {
    if size_of_optional < 2 {
        findings.invalid_headers = true;
        return None;
    }
    let magic_end = opt_start.checked_add(2)?;
    if !note_range(
        range_status(data.len(), file_size, magic_end as u64),
        findings,
    ) {
        return None;
    }
    let magic = read_u16(data, opt_start)?;
    let required = match magic {
        MAGIC_PE32 => OPT32_SIZE,
        MAGIC_PE32_PLUS => OPT64_SIZE,
        _ => {
            findings.invalid_headers = true;
            return None;
        }
    };
    let declared = usize::from(size_of_optional);
    if declared < required {
        findings.invalid_headers = true;
        return None;
    }
    let Some(optional_end) = opt_start.checked_add(declared) else {
        findings.invalid_headers = true;
        return None;
    };
    if !note_range(
        range_status(data.len(), file_size, optional_end as u64),
        findings,
    ) {
        return None;
    }
    let Some(entry_offset) = opt_start.checked_add(ENTRY_POINT_OFFSET) else {
        findings.invalid_headers = true;
        return None;
    };
    let Some(entry) = read_u32(data, entry_offset) else {
        findings.invalid_headers = true;
        return None;
    };
    Some((entry, optional_end))
}

fn read_sections(
    data: &[u8],
    file_size: u64,
    table_start: usize,
    number_of_sections: u16,
    findings: &mut Findings,
) -> Option<Vec<Section>> {
    let considered = usize::from(number_of_sections).min(MAX_SECTIONS);
    let mut sections = Vec::with_capacity(considered);
    if considered == 0 {
        return Some(sections);
    }
    let Some(table_end) = considered
        .checked_mul(SECTION_BYTES)
        .and_then(|bytes| table_start.checked_add(bytes))
    else {
        findings.invalid_headers = true;
        return None;
    };
    if !note_range(
        range_status(data.len(), file_size, table_end as u64),
        findings,
    ) {
        return None;
    }
    for index in 0..considered {
        let Some(entry_start) = index
            .checked_mul(SECTION_BYTES)
            .and_then(|offset| table_start.checked_add(offset))
        else {
            findings.invalid_headers = true;
            return None;
        };
        let Some(entry_end) = entry_start.checked_add(SECTION_BYTES) else {
            findings.invalid_headers = true;
            return None;
        };
        let Some(entry) = data.get(entry_start..entry_end) else {
            findings.invalid_headers = true;
            return None;
        };
        let Some(section) = parse_section(entry) else {
            findings.invalid_headers = true;
            return None;
        };
        sections.push(section);
    }
    Some(sections)
}

fn parse_section(entry: &[u8]) -> Option<Section> {
    let mut name = [0u8; 8];
    name.copy_from_slice(entry.get(..8)?);
    Some(Section {
        name,
        virtual_size: read_u32(entry, 8)?,
        virtual_address: read_u32(entry, 12)?,
        size_of_raw_data: read_u32(entry, 16)?,
        pointer_to_raw_data: read_u32(entry, 20)?,
        characteristics: read_u32(entry, 36)?,
    })
}

fn inspect_sections(
    sections: &[Section],
    entry_point: u32,
    file_size: u64,
    findings: &mut Findings,
) {
    for section in sections {
        if is_packer_name(&section.name) {
            findings.packer_section = true;
        }
        if section.characteristics & MEM_WRITE != 0 && section.characteristics & MEM_EXECUTE != 0 {
            findings.wx_section = true;
        }
        if has_invalid_name(&section.name) {
            findings.invalid_section_name = true;
        }
        if section.size_of_raw_data > 0 {
            let out_of_bounds = match raw_end(section) {
                Some(end) => end > file_size,
                None => true,
            };
            if out_of_bounds {
                findings.section_out_of_bounds = true;
            }
        }
    }
    if has_overlap(sections) {
        findings.overlapping_sections = true;
    }
    inspect_entry(sections, entry_point, findings);
}

fn raw_end(section: &Section) -> Option<u64> {
    u64::from(section.pointer_to_raw_data).checked_add(u64::from(section.size_of_raw_data))
}

fn virtual_end(section: &Section, size: u32) -> Option<u64> {
    u64::from(section.virtual_address).checked_add(u64::from(size))
}

fn has_overlap(sections: &[Section]) -> bool {
    for (index, first) in sections.iter().enumerate() {
        for second in sections.iter().skip(index.saturating_add(1)) {
            if raw_overlap(first, second) || virtual_overlap(first, second) {
                return true;
            }
        }
    }
    false
}

fn raw_overlap(first: &Section, second: &Section) -> bool {
    if first.size_of_raw_data == 0 || second.size_of_raw_data == 0 {
        return false;
    }
    let (Some(first_end), Some(second_end)) = (raw_end(first), raw_end(second)) else {
        return false;
    };
    let first_start = u64::from(first.pointer_to_raw_data);
    let second_start = u64::from(second.pointer_to_raw_data);
    first_start < second_end && second_start < first_end
}

fn virtual_overlap(first: &Section, second: &Section) -> bool {
    if first.virtual_size == 0 || second.virtual_size == 0 {
        return false;
    }
    let (Some(first_end), Some(second_end)) = (
        virtual_end(first, first.virtual_size),
        virtual_end(second, second.virtual_size),
    ) else {
        return false;
    };
    let first_start = u64::from(first.virtual_address);
    let second_start = u64::from(second.virtual_address);
    first_start < second_end && second_start < first_end
}

fn inspect_entry(sections: &[Section], entry_point: u32, findings: &mut Findings) {
    if entry_point == 0 {
        return;
    }
    let entry = u64::from(entry_point);
    let mut inside_any = false;
    let mut inside_non_exec = false;
    let mut inside_unbacked = false;
    for section in sections {
        let start = u64::from(section.virtual_address);
        let span = u64::from(section.virtual_size.max(section.size_of_raw_data));
        let Some(end) = start.checked_add(span) else {
            continue;
        };
        if entry >= start && entry < end {
            inside_any = true;
            if section.characteristics & MEM_EXECUTE == 0 {
                inside_non_exec = true;
            }
            if section.size_of_raw_data == 0 {
                inside_unbacked = true;
            }
        }
    }
    if !inside_any {
        findings.entry_outside_sections = true;
    }
    if inside_non_exec {
        findings.entry_outside_code = true;
    }
    if inside_unbacked {
        findings.entry_in_unbacked_section = true;
    }
}

fn section_name(name: &[u8; 8]) -> &[u8] {
    match name.iter().position(|&byte| byte == 0) {
        Some(index) => name.get(..index).unwrap_or_default(),
        None => name,
    }
}

fn is_packer_name(name: &[u8; 8]) -> bool {
    let actual = section_name(name);
    PACKER_NAMES
        .iter()
        .any(|candidate| actual.eq_ignore_ascii_case(candidate))
}

fn has_invalid_name(name: &[u8; 8]) -> bool {
    let mut seen_nul = false;
    for &byte in name {
        if seen_nul {
            if byte != 0 {
                return true;
            }
        } else if byte == 0 {
            seen_nul = true;
        } else if !(0x20..=0x7E).contains(&byte) {
            return true;
        }
    }
    false
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    let mut raw = [0u8; 2];
    raw.copy_from_slice(bytes);
    Some(u16::from_le_bytes(raw))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    let mut raw = [0u8; 4];
    raw.copy_from_slice(bytes);
    Some(u32::from_le_bytes(raw))
}
