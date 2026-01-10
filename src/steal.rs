use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::pe::{
    IMAGE_DIRECTORY_ENTRY_SECURITY, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE, ImageDosHeader,
};

fn align8(x: u64) -> u64 {
    (x + 7) & !7
}

pub fn steal(src_path: &str, dst_path: &str) -> io::Result<bool> {
    // 1) Open source and read headers
    let mut src = fs::File::open(src_path)?;

    // Read DOS Header
    src.seek(SeekFrom::Start(0))?;
    let dos = ImageDosHeader::read(&mut src)?;
    if dos.e_magic != IMAGE_DOS_SIGNATURE {
        return Ok(false);
    }

    src.seek(SeekFrom::Start(dos.e_lfanew as u64))?;
    // We assume 64-bit PE as per C++ code using IMAGE_NT_HEADERS64
    let nt = crate::pe::read_nt_headers_64(&mut src)?;

    if nt.signature != IMAGE_NT_SIGNATURE {
        return Ok(false);
    }

    if nt.optional_header.data_directories.len() <= IMAGE_DIRECTORY_ENTRY_SECURITY {
        // No certificate table entry
        return Ok(false);
    }

    let cert_dir = nt.optional_header.data_directories[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if cert_dir.virtual_address == 0 || cert_dir.size == 0 {
        return Ok(false);
    }

    // 2) Read the entire certificate table in one blob
    // For Security Directory, VirtualAddress is a File Offset.
    let mut blob = vec![0u8; cert_dir.size as usize];
    src.seek(SeekFrom::Start(cert_dir.virtual_address as u64))?;
    src.read_exact(&mut blob)?;

    // 3) Append to dst with 8-byte alignment
    let mut dst = OpenOptions::new().read(true).write(true).open(dst_path)?;

    let eof = dst.seek(SeekFrom::End(0))?;
    let write_off = align8(eof);

    if write_off > eof {
        let pad = vec![0u8; (write_off - eof) as usize];
        dst.write_all(&pad)?;
    }

    dst.write_all(&blob)?;

    // 4) Patch DataDirectory[4] in the target PE
    dst.seek(SeekFrom::Start(0))?;
    let dos2 = ImageDosHeader::read(&mut dst)?;

    // 4.1) Detect Target Architecture (PE32 vs PE64) to find correct DataDirectory offset
    // Signature (4) + FileHeader (20) = 24 bytes from e_lfanew
    let opt_header_start = (dos2.e_lfanew as u64) + 24;
    dst.seek(SeekFrom::Start(opt_header_start))?;
    let magic = dst.read_u16::<LittleEndian>()?;

    let dd_offset_from_opt = match magic {
        0x10b => 96,  // PE32: 96 bytes fixed
        0x20b => 112, // PE64: 112 bytes fixed
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Target is not a valid PE (unknown magic)",
            ));
        }
    };

    // DataDirectory[4] is Security
    let dd4_offset = opt_header_start
        + dd_offset_from_opt
        + (crate::pe::IMAGE_DIRECTORY_ENTRY_SECURITY as u64 * 8);

    dst.seek(SeekFrom::Start(dd4_offset))?;

    // Write VirtualAddress (file offset)
    dst.write_u32::<LittleEndian>(write_off as u32)?;
    // Write Size
    dst.write_u32::<LittleEndian>(cert_dir.size)?;

    Ok(true)
}
