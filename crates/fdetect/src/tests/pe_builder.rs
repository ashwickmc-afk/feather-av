//! Deterministic PE image builder for tests.
//!
//! All header writes are bounds-checked so the builder itself cannot panic on
//! the deliberately odd layouts used by malformed-input tests.

pub(crate) const SECTION_ENTRY_BYTES: usize = 40;

/// One section table entry.
#[derive(Debug, Clone)]
pub(crate) struct SectionSpec {
    pub(crate) name: [u8; 8],
    pub(crate) virtual_size: u32,
    pub(crate) virtual_address: u32,
    pub(crate) size_of_raw_data: u32,
    pub(crate) pointer_to_raw_data: u32,
    pub(crate) characteristics: u32,
}

impl SectionSpec {
    /// A valid, executable, backed `.text` section.
    pub(crate) fn text() -> Self {
        Self::named(b".text", 0x1000, 0x200, 0x200, 0x200, 0x6000_0020)
    }

    /// Build a section entry, padding or truncating `name` to 8 bytes.
    pub(crate) fn named(
        name: &[u8],
        virtual_address: u32,
        virtual_size: u32,
        pointer_to_raw_data: u32,
        size_of_raw_data: u32,
        characteristics: u32,
    ) -> Self {
        let mut padded = [0u8; 8];
        let take = name.len().min(8);
        if let (Some(dst), Some(src)) = (padded.get_mut(..take), name.get(..take)) {
            dst.copy_from_slice(src);
        }
        Self {
            name: padded,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
            characteristics,
        }
    }
}

/// PE image description with defaults that produce a clean 1024-byte binary.
#[derive(Debug, Clone)]
pub(crate) struct PeBuilder {
    pub(crate) plus: bool,
    pub(crate) e_lfanew: u32,
    pub(crate) magic: Option<u16>,
    pub(crate) number_of_sections: Option<u16>,
    pub(crate) size_of_optional: Option<u16>,
    pub(crate) entry: u32,
    pub(crate) sections: Vec<SectionSpec>,
    pub(crate) file_size: usize,
}

impl PeBuilder {
    /// Clean PE32 image with one `.text` section.
    pub(crate) fn pe32() -> Self {
        Self {
            plus: false,
            e_lfanew: 0x40,
            magic: None,
            number_of_sections: None,
            size_of_optional: None,
            entry: 0x1000,
            sections: vec![SectionSpec::text()],
            file_size: 0x400,
        }
    }

    /// Clean PE32+ image with one `.text` section.
    pub(crate) fn pe32_plus() -> Self {
        Self {
            plus: true,
            ..Self::pe32()
        }
    }

    /// Replace the section list with a single section.
    pub(crate) fn with_section(mut self, section: SectionSpec) -> Self {
        self.sections = vec![section];
        self
    }

    /// Render the image as bytes.
    pub(crate) fn build(&self) -> Vec<u8> {
        let mut image = vec![0u8; self.file_size.max(0x40)];
        put(&mut image, 0, b"MZ");
        put_u32(&mut image, 0x3C, self.e_lfanew);
        let lfanew = self.e_lfanew as usize;
        put(&mut image, lfanew, b"PE\0\0");
        let coff = lfanew.saturating_add(4);
        let machine = if self.plus { 0x8664u16 } else { 0x014cu16 };
        put_u16(&mut image, coff, machine);
        let count = self
            .number_of_sections
            .unwrap_or_else(|| u16::try_from(self.sections.len()).unwrap_or(u16::MAX));
        put_u16(&mut image, coff.saturating_add(2), count);
        let size_optional = self
            .size_of_optional
            .unwrap_or(if self.plus { 0xF0 } else { 0xE0 });
        put_u16(&mut image, coff.saturating_add(16), size_optional);
        put_u16(&mut image, coff.saturating_add(18), 0x0022);
        let opt = coff.saturating_add(20);
        let magic = self.magic.unwrap_or(if self.plus { 0x20b } else { 0x10b });
        put_u16(&mut image, opt, magic);
        put_u32(&mut image, opt.saturating_add(16), self.entry);
        let table = opt.saturating_add(usize::from(size_optional));
        for (index, section) in self.sections.iter().enumerate() {
            let Some(start) = index
                .checked_mul(SECTION_ENTRY_BYTES)
                .and_then(|offset| table.checked_add(offset))
            else {
                break;
            };
            write_section(&mut image, start, section);
        }
        image
    }
}

fn write_section(image: &mut [u8], start: usize, section: &SectionSpec) {
    put(image, start, &section.name);
    put_u32(image, start.saturating_add(8), section.virtual_size);
    put_u32(image, start.saturating_add(12), section.virtual_address);
    put_u32(image, start.saturating_add(16), section.size_of_raw_data);
    put_u32(image, start.saturating_add(20), section.pointer_to_raw_data);
    put_u32(image, start.saturating_add(36), section.characteristics);
}

fn put(image: &mut [u8], offset: usize, bytes: &[u8]) {
    let Some(end) = offset.checked_add(bytes.len()) else {
        return;
    };
    if let Some(slot) = image.get_mut(offset..end) {
        slot.copy_from_slice(bytes);
    }
}

fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    put(image, offset, &value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    put(image, offset, &value.to_le_bytes());
}
