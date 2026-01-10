#![allow(dead_code)]
use byteorder::{LittleEndian, ReadBytesExt};
use std::io::{self, Read, Seek, SeekFrom};

pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // MZ
pub const IMAGE_NT_SIGNATURE: u32 = 0x00004550; // PE\0\0

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct ImageDosHeader {
    pub e_magic: u16,
    pub e_cblp: u16,
    pub e_cp: u16,
    pub e_crlc: u16,
    pub e_cparhdr: u16,
    pub e_minalloc: u16,
    pub e_maxalloc: u16,
    pub e_ss: u16,
    pub e_sp: u16,
    pub e_csum: u16,
    pub e_ip: u16,
    pub e_cs: u16,
    pub e_lfarlc: u16,
    pub e_ovno: u16,
    pub e_res: [u16; 4],
    pub e_oemid: u16,
    pub e_oeminfo: u16,
    pub e_res2: [u16; 10],
    pub e_lfanew: i32,
}

impl ImageDosHeader {
    pub fn read<R: Read>(reader: &mut R) -> io::Result<Self> {
        let e_magic = reader.read_u16::<LittleEndian>()?;
        let e_cblp = reader.read_u16::<LittleEndian>()?;
        let e_cp = reader.read_u16::<LittleEndian>()?;
        let e_crlc = reader.read_u16::<LittleEndian>()?;
        let e_cparhdr = reader.read_u16::<LittleEndian>()?;
        let e_minalloc = reader.read_u16::<LittleEndian>()?;
        let e_maxalloc = reader.read_u16::<LittleEndian>()?;
        let e_ss = reader.read_u16::<LittleEndian>()?;
        let e_sp = reader.read_u16::<LittleEndian>()?;
        let e_csum = reader.read_u16::<LittleEndian>()?;
        let e_ip = reader.read_u16::<LittleEndian>()?;
        let e_cs = reader.read_u16::<LittleEndian>()?;
        let e_lfarlc = reader.read_u16::<LittleEndian>()?;
        let e_ovno = reader.read_u16::<LittleEndian>()?;
        let mut e_res = [0u16; 4];
        reader.read_u16_into::<LittleEndian>(&mut e_res)?;
        let e_oemid = reader.read_u16::<LittleEndian>()?;
        let e_oeminfo = reader.read_u16::<LittleEndian>()?;
        let mut e_res2 = [0u16; 10];
        reader.read_u16_into::<LittleEndian>(&mut e_res2)?;
        let e_lfanew = reader.read_i32::<LittleEndian>()?;

        Ok(Self {
            e_magic,
            e_cblp,
            e_cp,
            e_crlc,
            e_cparhdr,
            e_minalloc,
            e_maxalloc,
            e_ss,
            e_sp,
            e_csum,
            e_ip,
            e_cs,
            e_lfarlc,
            e_ovno,
            e_res,
            e_oemid,
            e_oeminfo,
            e_res2,
            e_lfanew,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct ImageDataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

impl ImageDataDirectory {
    pub fn read<R: Read>(reader: &mut R) -> io::Result<Self> {
        Ok(Self {
            virtual_address: reader.read_u32::<LittleEndian>()?,
            size: reader.read_u32::<LittleEndian>()?,
        })
    }
}

// We only need a subset of NT headers to find DataDirectory
pub struct NtHeaders64 {
    pub signature: u32,
    pub file_header: ImageFileHeader,
    pub optional_header: ImageOptionalHeader64,
}

pub struct ImageFileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

pub struct ImageOptionalHeader64 {
    pub magic: u16,
    // ... skipped many fields ...
    pub number_of_rva_and_sizes: u32,
    pub data_directories: Vec<ImageDataDirectory>,
}

pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;

pub fn read_nt_headers_64<R: Read + Seek>(reader: &mut R) -> io::Result<NtHeaders64> {
    let signature = reader.read_u32::<LittleEndian>()?;

    // File Header
    let machine = reader.read_u16::<LittleEndian>()?;
    let number_of_sections = reader.read_u16::<LittleEndian>()?;
    let time_date_stamp = reader.read_u32::<LittleEndian>()?;
    let pointer_to_symbol_table = reader.read_u32::<LittleEndian>()?;
    let number_of_symbols = reader.read_u32::<LittleEndian>()?;
    let size_of_optional_header = reader.read_u16::<LittleEndian>()?;
    let characteristics = reader.read_u16::<LittleEndian>()?;

    let file_header = ImageFileHeader {
        machine,
        number_of_sections,
        time_date_stamp,
        pointer_to_symbol_table,
        number_of_symbols,
        size_of_optional_header,
        characteristics,
    };

    // Optional Header
    // We need to read enough to get to DataDictionaries.
    // The fixed part of OptionalHeader64 is 112 bytes before DataDirectories.
    // Let's verify:
    // Magic (2) + ... + NumberOfRvaAndSizes (4) is at offset 108 (0x6C).
    // Let's just seek to DataDirectories if we can?
    // No, we need to ensure we are reading correctly.

    // Standard fields (24 bytes) + Windows specific fields (88 bytes) = 112 bytes
    // Data Directories follow immediately.

    let magic = reader.read_u16::<LittleEndian>()?;
    if magic != 0x20b {
        // PE32+
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a PE32+ (64-bit) file",
        ));
    }

    // Skip 106 bytes to reach NumberOfRvaAndSizes
    reader.seek(SeekFrom::Current(106))?;

    let number_of_rva_and_sizes = reader.read_u32::<LittleEndian>()?;

    let mut data_directories = Vec::with_capacity(number_of_rva_and_sizes as usize);
    for _ in 0..number_of_rva_and_sizes {
        data_directories.push(ImageDataDirectory::read(reader)?);
    }

    Ok(NtHeaders64 {
        signature,
        file_header,
        optional_header: ImageOptionalHeader64 {
            magic,
            number_of_rva_and_sizes,
            data_directories,
        },
    })
}
