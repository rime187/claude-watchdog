use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

const MAX_ICON_DIMENSION: u32 = 4096;

/// Render a crisp RGBA shield + radar emblem for the Claude Watchdog desktop app.
pub fn render_shield_icon_rgba(size: u32) -> Vec<u8> {
    if size == 0 || size > MAX_ICON_DIMENSION {
        return Vec::new();
    }
    let dim = size as usize;
    let mut rgba = vec![0u8; dim * dim * 4];
    let s = size as f32;

    for y in 0..size {
        for x in 0..size {
            let nx = ((x as f32 + 0.5) / s) * 2.0 - 1.0; // -1..1
            let ny = ((y as f32 + 0.5) / s) * 2.0 - 1.0; // -1..1

            // Rounded shield SDF
            let top_arch = -0.82 + 0.14 * nx * nx;
            let width_at_y = if ny < 0.05 {
                0.78 - 0.04 * (ny + 0.82).max(0.0)
            } else {
                // Smooth taper to shield bottom point at ny = 0.88
                let t = ((ny - 0.05) / 0.83).clamp(0.0, 1.0);
                0.74 * (1.0 - t * t).max(0.0)
            };

            let inside_outer = ny >= top_arch && ny <= 0.88 && nx.abs() <= width_at_y;
            let border_dist = (width_at_y - nx.abs()).min(ny - top_arch).min(0.88 - ny);

            let idx = ((y as usize) * dim + (x as usize)) * 4;
            if !inside_outer {
                rgba[idx..idx + 4].copy_from_slice(&[0, 0, 0, 0]);
                continue;
            }

            // Smooth anti-aliased edge
            let alpha = ((border_dist * s * 0.55).clamp(0.0, 1.0) * 255.0) as u8;

            // Base shield gradient (deep slate -> emerald-tinted steel)
            let grad = ((ny + 0.85) / 1.75).clamp(0.0, 1.0);
            let mut r = (20.0 + 10.0 * (1.0 - grad)) as u8;
            let mut g = (34.0 + 28.0 * (1.0 - grad)) as u8;
            let mut b = (52.0 + 24.0 * (1.0 - grad)) as u8;

            // Bright emerald shield rim
            if border_dist < 0.11 {
                r = 46;
                g = 204;
                b = 113;
            }

            // Subtle radar eye / watch ring in the center of the shield
            let cy = ny + 0.04;
            let dist = (nx * nx + cy * cy).sqrt();
            if (dist - 0.34).abs() < 0.055 {
                r = 88;
                g = 230;
                b = 152;
            } else if dist < 0.15 {
                // Inner glowing pupil dot
                r = 120;
                g = 255;
                b = 185;
            } else if dist < 0.30 && (nx + cy).abs() < 0.035 && nx > 0.0 && cy < 0.0 {
                // Radar sweep needle
                r = 160;
                g = 255;
                b = 200;
            }

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = alpha;
        }
    }
    rgba
}

fn ensure_parent_dir(out_path: &Path) -> io::Result<()> {
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Write a standard Windows .ico file (32-bit BGRA BMP-in-ICO, zero extra deps)
/// with crisp 64x64 and 32x32 frames for Start Menu & Explorer shortcuts.
pub fn write_windows_ico(out_path: &Path) -> io::Result<()> {
    let sizes = [32u32, 64u32];
    let mut images: Vec<(u32, Vec<u8>)> = Vec::new();

    for &sz in &sizes {
        let rgba = render_shield_icon_rgba(sz);
        let bmp = encode_ico_dib_bgra(&rgba, sz);
        images.push((sz, bmp));
    }

    let count = images.len() as u16;
    let header_size = 6 + (images.len() * 16);
    let mut ico = Vec::new();

    // ICONDIR
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    ico.extend_from_slice(&count.to_le_bytes());

    let mut offset = header_size as u32;
    for (sz, bmp) in &images {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        ico.push(dim); // width
        ico.push(dim); // height
        ico.push(0); // color count
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bpp
        ico.extend_from_slice(&(bmp.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += bmp.len() as u32;
    }

    for (_, bmp) in images {
        ico.extend_from_slice(&bmp);
    }

    ensure_parent_dir(out_path)?;
    fs::write(out_path, ico)
}

fn encode_ico_dib_bgra(rgba: &[u8], size: u32) -> Vec<u8> {
    let w = size as usize;
    let h = size as usize;
    let and_row_bytes = w.div_ceil(32) * 4;
    let image_size = (w * h * 4 + and_row_bytes * h) as u32;

    let mut buf = Vec::with_capacity(40 + image_size as usize);
    // BITMAPINFOHEADER (40 bytes), biHeight = 2 * h for ICO XOR+AND mask
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(size as i32).to_le_bytes());
    buf.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes()); // planes
    buf.extend_from_slice(&32u16.to_le_bytes()); // bpp
    buf.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    buf.extend_from_slice(&image_size.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up BGRA pixel rows
    for y in (0..h).rev() {
        for x in 0..w {
            let idx = (y * w + x) * 4;
            buf.push(rgba[idx + 2]); // B
            buf.push(rgba[idx + 1]); // G
            buf.push(rgba[idx]); // R
            buf.push(rgba[idx + 3]); // A
        }
    }

    // Bottom-up 1-bit AND transparency mask
    for y in (0..h).rev() {
        let mut row = vec![0u8; and_row_bytes];
        for x in 0..w {
            let a = rgba[(y * w + x) * 4 + 3];
            if a < 16 {
                row[x / 8] |= 0x80 >> (x % 8);
            }
        }
        buf.extend_from_slice(&row);
    }

    buf
}

/// Write a valid RGBA PNG icon (used by macOS .app / .icns generator and Linux .desktop launcher).
pub fn write_png_icon(out_path: &Path, size: u32) -> io::Result<()> {
    if size == 0 || size > MAX_ICON_DIMENSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("icon size must be in 1..={MAX_ICON_DIMENSION}, got {size}"),
        ));
    }
    let dim = size as usize;
    let rgba = render_shield_icon_rgba(size);
    let mut raw_scanlines = Vec::with_capacity(dim * (dim * 4 + 1));
    let row_bytes = dim * 4;
    for y in 0..dim {
        raw_scanlines.push(0u8); // filter type 0 (None)
        raw_scanlines.extend_from_slice(&rgba[y * row_bytes..(y + 1) * row_bytes]);
    }

    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::best());
    zlib.write_all(&raw_scanlines)?;
    let idat = zlib.finish()?;

    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);

    ensure_parent_dir(out_path)?;
    fs::write(out_path, png)
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_png(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_png(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
