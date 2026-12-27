//! PE heuristic behavior tests.

use crate::pe::{analyze_pe, PE_CAPTURE_BYTES};
use crate::tests::pe_builder::{PeBuilder, SectionSpec};
use crate::tests::{empty_rules, CHUNK_SIZES};
use crate::Analyzer;

const ORDER: [&str; 12] = [
    "pe_invalid_headers",
    "pe_headers_out_of_range",
    "pe_no_sections",
    "pe_too_many_sections",
    "pe_packer_section",
    "pe_wx_section",
    "pe_invalid_section_name",
    "pe_section_out_of_bounds",
    "pe_overlapping_sections",
    "pe_entry_outside_sections",
    "pe_entry_outside_code",
    "pe_entry_in_unbacked_section",
];

fn streamed(image: &[u8], file_size: u64, chunk: usize) -> Vec<String> {
    let mut analyzer = Analyzer::new(empty_rules());
    for piece in image.chunks(chunk.max(1)) {
        analyzer.update(piece);
    }
    analyzer
        .finish(file_size)
        .into_iter()
        .map(|found| found.label)
        .collect()
}

fn pe_labels(image: &[u8]) -> Vec<String> {
    streamed(image, image.len() as u64, 64)
}

fn direct(prefix: &[u8], file_size: u64) -> Vec<String> {
    analyze_pe(prefix, file_size)
        .into_iter()
        .map(|found| found.label)
        .collect()
}

fn expect(labels: Vec<String>, expected: &[&str]) {
    let wanted: Vec<String> = expected.iter().map(|label| (*label).to_string()).collect();
    assert_eq!(labels, wanted);
}

fn assert_known_ordered(labels: &[String]) {
    let mut last: Option<usize> = None;
    for label in labels {
        let Some(index) = ORDER.iter().position(|known| label.as_str() == *known) else {
            panic!("unknown PE label `{label}` in {labels:?}");
        };
        if let Some(previous) = last {
            assert!(
                index > previous,
                "label `{label}` duplicated or out of order in {labels:?}"
            );
        }
        last = Some(index);
    }
}

fn section(name: &[u8], characteristics: u32) -> SectionSpec {
    SectionSpec::named(name, 0x1000, 0x200, 0x200, 0x200, characteristics)
}

fn single(section: SectionSpec) -> PeBuilder {
    PeBuilder::pe32().with_section(section)
}

const EXEC: u32 = 0x6000_0020;
const WRITE: u32 = 0xC000_0020;
const WX: u32 = 0xE000_0020;

#[test]
fn clean_pe32_and_pe32_plus_are_silent() {
    for builder in [PeBuilder::pe32(), PeBuilder::pe32_plus()] {
        let image = builder.build();
        for &chunk in &CHUNK_SIZES {
            expect(streamed(&image, image.len() as u64, chunk), &[]);
        }
        expect(direct(&image, image.len() as u64), &[]);
    }
}

#[test]
fn non_pe_and_mz_only_inputs_are_silent() {
    for data in [&b""[..], b"hello world", b"MZ", b"ZM", b"\x7fELF"] {
        expect(pe_labels(data), &[]);
    }
    let mut mz_only = vec![0u8; 0x200];
    mz_only[..2].copy_from_slice(b"MZ");
    expect(pe_labels(&mz_only), &[]);
    assert!(direct(&mz_only, 0x20_0000).is_empty());
}

#[test]
fn insane_or_non_pe_offsets_are_silent() {
    let mut image = vec![0u8; 0x200];
    image[..2].copy_from_slice(b"MZ");
    let cases = [0u32, 0x3F, 0x200, 0x1000_0001, 0xFFFF_FFFF];
    for lfanew in cases {
        image[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
        expect(pe_labels(&image), &[]);
    }
    image[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    image[0x40..0x44].copy_from_slice(b"NOPE");
    expect(pe_labels(&image), &[]);
    image[0x40..0x44].copy_from_slice(b"PE\0\x01");
    expect(pe_labels(&image), &[]);
}

#[test]
fn invalid_headers_report_only_invalid_headers() {
    let bad_magic = PeBuilder {
        magic: Some(0x107),
        ..PeBuilder::pe32()
    };
    expect(pe_labels(&bad_magic.build()), &["pe_invalid_headers"]);

    for size in [0u16, 1, 2, 0x10, 0xDF] {
        let short_optional = PeBuilder {
            size_of_optional: Some(size),
            ..PeBuilder::pe32()
        };
        expect(pe_labels(&short_optional.build()), &["pe_invalid_headers"]);
    }
    let image = PeBuilder::pe32().build();
    expect(direct(&image[..0x50], 0x50), &["pe_invalid_headers"]);
    expect(direct(&image[..0x58], 0x58), &["pe_invalid_headers"]);
    expect(direct(&image[..0x100], 0x100), &["pe_invalid_headers"]);
    expect(direct(&image[..0x100], 0x80), &["pe_invalid_headers"]);
}

#[test]
fn huge_section_and_optional_counts_stay_bounded() {
    let weird = PeBuilder {
        number_of_sections: Some(0xFFFF),
        size_of_optional: Some(0xFFFF),
        entry: 0,
        ..PeBuilder::pe32()
    };
    let labels = pe_labels(&weird.build());
    assert_known_ordered(&labels);
    expect(labels, &["pe_invalid_headers", "pe_too_many_sections"]);
}

#[test]
fn headers_out_of_range_checks() {
    let image = PeBuilder::pe32().build();
    let size = image.len() as u64;
    expect(direct(&image[..0x45], size), &["pe_headers_out_of_range"]);
    expect(direct(&image[..0x140], size), &["pe_headers_out_of_range"]);

    let lfanew = 0x1000_0000u32;
    let mut tiny = vec![0u8; 0x100];
    tiny[..2].copy_from_slice(b"MZ");
    tiny[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
    expect(
        direct(&tiny, u64::from(lfanew) + 4),
        &["pe_headers_out_of_range"],
    );
}

#[test]
fn headers_beyond_capture_only_report_out_of_range() {
    let lfanew: u32 = (PE_CAPTURE_BYTES as u32) + 0x100;
    let file_size = u64::from(lfanew) + 0x1000;
    let mut prefix = vec![0u8; PE_CAPTURE_BYTES];
    prefix[..2].copy_from_slice(b"MZ");
    prefix[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
    assert_eq!(PE_CAPTURE_BYTES, 2 * 1024 * 1024);
    expect(
        streamed(&prefix, file_size, 65536),
        &["pe_headers_out_of_range"],
    );
    expect(direct(&prefix, file_size), &["pe_headers_out_of_range"]);
    expect(
        direct(&prefix[..0x100], file_size),
        &["pe_headers_out_of_range"],
    );
}

#[test]
fn section_count_heuristics() {
    let none = PeBuilder {
        number_of_sections: Some(0),
        sections: Vec::new(),
        entry: 0,
        ..PeBuilder::pe32()
    };
    expect(pe_labels(&none.build()), &["pe_no_sections"]);

    let none_with_entry = PeBuilder {
        entry: 0x1000,
        ..none
    };
    expect(
        pe_labels(&none_with_entry.build()),
        &["pe_no_sections", "pe_entry_outside_sections"],
    );

    let many = |count: usize| PeBuilder {
        number_of_sections: None,
        entry: 0,
        file_size: 0x2000,
        sections: (0..count)
            .map(|_| SectionSpec::named(b".text", 0, 0, 0, 0, 0))
            .collect(),
        ..PeBuilder::pe32()
    };
    expect(pe_labels(&many(2).build()), &[]);
    expect(pe_labels(&many(96).build()), &[]);
    expect(pe_labels(&many(97).build()), &["pe_too_many_sections"]);
}

#[test]
fn packer_names_are_case_insensitive() {
    for name in [&b"UPX0"[..], b"upx0", b".aspack", b".FSG!", b".VMP1"] {
        expect(
            pe_labels(&single(section(name, EXEC)).build()),
            &["pe_packer_section"],
        );
    }
    for name in [&b".text"[..], b"upx", b"UPX", b".data"] {
        expect(pe_labels(&single(section(name, EXEC)).build()), &[]);
    }
}

#[test]
fn writable_executable_sections_are_flagged() {
    expect(
        pe_labels(&single(section(b".wx", WX)).build()),
        &["pe_wx_section"],
    );
    expect(pe_labels(&single(section(b".wx", EXEC)).build()), &[]);
    let read_write = PeBuilder {
        entry: 0,
        ..single(section(b".rw", WRITE))
    };
    expect(pe_labels(&read_write.build()), &[]);
    let read_write_exec = 0xE000_0020;
    expect(
        pe_labels(&single(section(b".rwx", read_write_exec)).build()),
        &["pe_wx_section"],
    );
}

#[test]
fn invalid_section_names_are_flagged() {
    let mut control = section(b".text", EXEC);
    control.name = [b'.', b't', 1, b'x', b't', 0, 0, 0];
    expect(
        pe_labels(&single(control).build()),
        &["pe_invalid_section_name"],
    );
    let mut trailing = section(b".text", EXEC);
    trailing.name = [b'a', b'b', 0, b'c', 0, 0, 0, 0];
    expect(
        pe_labels(&single(trailing).build()),
        &["pe_invalid_section_name"],
    );
    for bad in [0x1Fu8, 0x7F, 0x80, 0xFF] {
        let mut spec = section(b".text", EXEC);
        spec.name = [b'a', bad, 0, 0, 0, 0, 0, 0];
        expect(
            pe_labels(&single(spec).build()),
            &["pe_invalid_section_name"],
        );
    }
    for good in [&b"a b~!"[..], b"12345678", b".text\0\0\0"] {
        expect(pe_labels(&single(section(good, EXEC)).build()), &[]);
    }
}

#[test]
fn section_out_of_bounds_checks() {
    let bad = SectionSpec::named(b".text", 0x1000, 0x200, 0x300, 0x200, EXEC);
    expect(
        pe_labels(&single(bad).build()),
        &["pe_section_out_of_bounds"],
    );
    let exact = SectionSpec::named(b".text", 0x1000, 0x200, 0x200, 0x200, EXEC);
    expect(pe_labels(&single(exact).build()), &[]);
    let unbacked = SectionSpec::named(b".bss", 0x1000, 0x200, 0xFFFF_FFF0, 0, EXEC);
    let unbacked_without_entry = PeBuilder {
        entry: 0,
        ..single(unbacked)
    };
    expect(pe_labels(&unbacked_without_entry.build()), &[]);
    let overflow = SectionSpec::named(b".text", 0x1000, 0x200, 0xFFFF_FFF8, 0x10, EXEC);
    expect(
        pe_labels(&single(overflow).build()),
        &["pe_section_out_of_bounds"],
    );
}

fn two_sections(first: SectionSpec, second: SectionSpec, entry: u32) -> PeBuilder {
    PeBuilder {
        entry,
        sections: vec![first, second],
        ..PeBuilder::pe32()
    }
}

#[test]
fn raw_and_virtual_overlaps_are_detected() {
    let first = SectionSpec::named(b".text1", 0x1000, 0x200, 0x200, 0x200, EXEC);
    let raw_second = SectionSpec::named(b".text2", 0x3000, 0x200, 0x300, 0x100, EXEC);
    expect(
        pe_labels(&two_sections(first.clone(), raw_second, 0x1000).build()),
        &["pe_overlapping_sections"],
    );

    let virt_first = SectionSpec::named(b".text1", 0x1000, 0x200, 0x200, 0x100, EXEC);
    let virt_second = SectionSpec::named(b".text2", 0x1100, 0x100, 0x300, 0x100, EXEC);
    expect(
        pe_labels(&two_sections(virt_first.clone(), virt_second, 0x1000).build()),
        &["pe_overlapping_sections"],
    );

    let adjacent = SectionSpec::named(b".text2", 0x1200, 0x100, 0x300, 0x100, EXEC);
    expect(
        pe_labels(&two_sections(virt_first.clone(), adjacent, 0x1000).build()),
        &[],
    );
    let zero_sized = SectionSpec::named(b".bss", 0x1100, 0, 0x200, 0, EXEC);
    expect(
        pe_labels(&two_sections(virt_first, zero_sized, 0x1000).build()),
        &[],
    );
}

#[test]
fn entry_point_outside_sections() {
    expect(pe_labels(&PeBuilder::pe32().build()), &[]);
    for entry in [0x5000, 0x1200, 0xFFF, 1] {
        let builder = PeBuilder {
            entry,
            ..PeBuilder::pe32()
        };
        expect(pe_labels(&builder.build()), &["pe_entry_outside_sections"]);
    }
    let zero_entry = PeBuilder {
        entry: 0,
        ..PeBuilder::pe32()
    };
    expect(pe_labels(&zero_entry.build()), &[]);
}

#[test]
fn entry_point_in_non_executable_section() {
    let data = SectionSpec::named(b".data", 0x1000, 0x200, 0x200, 0x200, 0xC000_0040);
    expect(pe_labels(&single(data).build()), &["pe_entry_outside_code"]);
    let read_only = SectionSpec::named(b".rdata", 0x1000, 0x200, 0x200, 0x200, 0x4000_0040);
    expect(
        pe_labels(&single(read_only).build()),
        &["pe_entry_outside_code"],
    );
}

#[test]
fn entry_point_in_unbacked_section() {
    let bss = SectionSpec::named(b".bss", 0x1000, 0x200, 0, 0, EXEC);
    expect(
        pe_labels(&single(bss).build()),
        &["pe_entry_in_unbacked_section"],
    );
    let non_exec_bss = SectionSpec::named(b".bss", 0x1000, 0x200, 0, 0, 0xC000_0080);
    expect(
        pe_labels(&single(non_exec_bss).build()),
        &["pe_entry_outside_code", "pe_entry_in_unbacked_section"],
    );
}

#[test]
fn entry_span_uses_larger_of_virtual_and_raw_size() {
    let mixed = SectionSpec {
        name: *b".text\0\0\0",
        virtual_size: 0x100,
        virtual_address: 0x1000,
        size_of_raw_data: 0x200,
        pointer_to_raw_data: 0x200,
        characteristics: EXEC,
    };
    let inside = PeBuilder {
        entry: 0x1180,
        ..single(mixed.clone())
    };
    expect(pe_labels(&inside.build()), &[]);
    let outside = PeBuilder {
        entry: 0x1200,
        ..single(mixed)
    };
    expect(pe_labels(&outside.build()), &["pe_entry_outside_sections"]);
}

fn combined_image() -> Vec<u8> {
    let first = section(b"UPX0", WX);
    let mut second = SectionSpec::named(b".data", 0x1100, 0x100, 0x300, 0x200, 0);
    second.name = [b'U', b'P', b'X', 1, 0, 0, 0, 0];
    two_sections(first, second, 0x1150).build()
}

#[test]
fn combined_findings_follow_fixed_order() {
    let image = combined_image();
    expect(
        pe_labels(&image),
        &[
            "pe_packer_section",
            "pe_wx_section",
            "pe_invalid_section_name",
            "pe_section_out_of_bounds",
            "pe_overlapping_sections",
            "pe_entry_outside_code",
        ],
    );
    for &chunk in &[1usize, 7, 64] {
        expect(
            streamed(&image, image.len() as u64, chunk),
            &[
                "pe_packer_section",
                "pe_wx_section",
                "pe_invalid_section_name",
                "pe_section_out_of_bounds",
                "pe_overlapping_sections",
                "pe_entry_outside_code",
            ],
        );
    }
}

#[test]
fn truncated_and_malformed_inputs_never_panic() {
    let image = combined_image();
    let size = image.len() as u64;
    for cut in 0..=image.len() {
        let labels = direct(&image[..cut], size);
        assert_known_ordered(&labels);
    }
    for file_size in [0u64, 1, 0x3C, 0x40, 0x44, 0x58, 0x100, 0x400, u64::MAX] {
        let labels = direct(&image, file_size);
        assert_known_ordered(&labels);
    }
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for case in 0..64 {
        let mut buffer = vec![0u8; 0x40 + (case * 7) % 0x300];
        for byte in &mut buffer {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        if buffer.len() >= 2 {
            buffer[..2].copy_from_slice(b"MZ");
        }
        if buffer.len() >= 0x40 {
            let lfanew = 0x40u32 + ((case as u32) * 0x20) % 0x200;
            buffer[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
        }
        let labels = direct(&buffer, buffer.len() as u64);
        assert_known_ordered(&labels);
    }
}

#[test]
fn streaming_pe_prefix_matches_direct_analysis() {
    let image = combined_image();
    let file_size = image.len() as u64;
    let joined = pe_labels(&image);
    for &chunk in &CHUNK_SIZES {
        assert_eq!(streamed(&image, file_size, chunk), joined);
    }
    let mut trailing = image.clone();
    trailing.extend_from_slice(&[0xAAu8; 0x100]);
    assert_eq!(direct(&trailing, file_size), joined);
    assert_eq!(streamed(&trailing, file_size, 13), joined);
}
