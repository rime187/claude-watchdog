use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

pub const MAX_ASAR_HEADER_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ASAR_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AsarEntry {
    pub path: String,
    pub size: u64,
    pub offset: Option<u64>,
    pub unpacked: bool,
}

/// Streaming zero-dependency Electron ASAR archive reader.
/// Keeps peak memory tiny by reading individual entries on demand with strict bounds validation.
pub struct AsarArchive {
    file: File,
    file_len: u64,
    base_offset: u64,
    pub path: PathBuf,
    pub entries: Vec<AsarEntry>,
}

impl AsarArchive {
    pub fn open(asar_path: &Path) -> io::Result<Self> {
        let mut file = File::open(asar_path)?;
        let file_len = file.metadata()?.len();
        if file_len < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ASAR file smaller than 16-byte header prefix",
            ));
        }

        let mut prefix = [0u8; 16];
        file.read_exact(&mut prefix)?;

        let header_payload_size =
            u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]) as u64;
        let header_string_size =
            u32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]) as u64;
        if header_string_size == 0 || header_string_size > MAX_ASAR_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid ASAR header size ({header_string_size})"),
            ));
        }

        let header_end = 16u64.checked_add(header_string_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ASAR header size overflow")
        })?;
        if header_end > file_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("ASAR header ({header_end} bytes) exceeds file size ({file_len} bytes)"),
            ));
        }

        let base_offset = 8u64.checked_add(header_payload_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ASAR base_offset overflow")
        })?;
        if base_offset < header_end || base_offset > file_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid ASAR base_offset ({base_offset}) for file size ({file_len})"),
            ));
        }

        let header_alloc = usize::try_from(header_string_size).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "ASAR header size exceeds usize")
        })?;
        let mut header_buf = vec![0u8; header_alloc];
        file.read_exact(&mut header_buf)?;
        let header: Value = serde_json::from_slice(&header_buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let mut entries = Vec::new();
        walk_header(&header, "", &mut entries);

        Ok(Self {
            file,
            file_len,
            base_offset,
            path: asar_path.to_path_buf(),
            entries,
        })
    }

    pub fn read_bytes(&mut self, entry: &AsarEntry) -> io::Result<Option<Vec<u8>>> {
        if entry.size > MAX_ASAR_ENTRY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ASAR entry {} exceeds max allowed size ({} bytes)",
                    entry.path, entry.size
                ),
            ));
        }

        if entry.unpacked {
            let unpacked_path =
                resolve_unpacked_entry_path(&self.path, &entry.path).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Unsafe unpacked ASAR entry path: {}", entry.path),
                    )
                })?;
            if !unpacked_path.is_file() {
                return Ok(None);
            }
            let meta = fs::metadata(&unpacked_path)?;
            if meta.len() > MAX_ASAR_ENTRY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Unpacked ASAR entry {} exceeds max allowed size ({} bytes)",
                        entry.path,
                        meta.len()
                    ),
                ));
            }
            return fs::read(&unpacked_path).map(Some);
        }

        let Some(offset) = entry.offset else {
            return Ok(None);
        };
        let start = self.base_offset.checked_add(offset).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ASAR entry offset overflow")
        })?;
        let end = start.checked_add(entry.size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ASAR entry end offset overflow")
        })?;
        if end > self.file_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "ASAR entry {} out of file bounds ({end} > {})",
                    entry.path, self.file_len
                ),
            ));
        }
        if entry.size == 0 {
            return Ok(Some(Vec::new()));
        }
        let alloc_len = usize::try_from(entry.size).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "ASAR entry size exceeds usize")
        })?;
        let mut buf = vec![0u8; alloc_len];
        self.file.seek(SeekFrom::Start(start))?;
        self.file.read_exact(&mut buf)?;
        Ok(Some(buf))
    }

    pub fn read_string(&mut self, entry: &AsarEntry) -> io::Result<Option<String>> {
        match self.read_bytes(entry)? {
            Some(buf) => Ok(Some(String::from_utf8_lossy(&buf).into_owned())),
            None => Ok(None),
        }
    }
}

fn resolve_unpacked_entry_path(asar_path: &Path, rel_path: &str) -> Option<PathBuf> {
    if rel_path.is_empty() {
        return None;
    }
    let mut unpacked_root = asar_path.as_os_str().to_os_string();
    unpacked_root.push(".unpacked");
    let mut out = PathBuf::from(unpacked_root);
    let mut has_normal = false;

    for seg in rel_path.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return None;
        }
        for comp in Path::new(seg).components() {
            match comp {
                Component::Normal(c) => {
                    out.push(c);
                    has_normal = true;
                }
                _ => return None,
            }
        }
    }

    has_normal.then_some(out)
}

fn walk_header(node: &Value, prefix: &str, out: &mut Vec<AsarEntry>) {
    let Some(obj) = node.as_object() else {
        return;
    };
    if let Some(files) = obj.get("files").and_then(|v| v.as_object()) {
        for (name, child) in files {
            if name.is_empty() {
                continue;
            }
            let next = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            walk_header(child, &next, out);
        }
    } else {
        if prefix.is_empty() || obj.contains_key("link") {
            return;
        }
        let Some(size) = obj.get("size").and_then(|v| v.as_u64()) else {
            return;
        };
        let unpacked = obj
            .get("unpacked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let offset = obj.get("offset").and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        });
        out.push(AsarEntry {
            path: prefix.to_string(),
            size,
            offset,
            unpacked,
        });
    }
}

/// Build a valid ASAR archive on disk from a relative-path -> bytes map (used by tests).
pub fn create_asar(files: &BTreeMap<String, Vec<u8>>, out_path: &Path) -> io::Result<()> {
    let mut root = Value::Object({
        let mut m = Map::new();
        m.insert("files".to_string(), Value::Object(Map::new()));
        m
    });
    let mut payload_chunks: Vec<&[u8]> = Vec::new();
    let mut offset: u64 = 0;

    for (rel_path, content) in files {
        let parts: Vec<&str> = rel_path
            .split(['/', '\\'])
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            continue;
        }
        let mut cursor = &mut root;
        for dir in &parts[..parts.len() - 1] {
            let map = cursor
                .get_mut("files")
                .and_then(|v| v.as_object_mut())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("ASAR directory collides with file entry in path: {rel_path}"),
                    )
                })?;
            cursor = map.entry((*dir).to_string()).or_insert_with(|| {
                let mut m = Map::new();
                m.insert("files".to_string(), Value::Object(Map::new()));
                Value::Object(m)
            });
        }
        let leaf = parts[parts.len() - 1];
        let map = cursor
            .get_mut("files")
            .and_then(|v| v.as_object_mut())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("ASAR leaf parent collides with file entry in path: {rel_path}"),
                )
            })?;
        let mut meta = Map::new();
        meta.insert("size".to_string(), Value::from(content.len() as u64));
        meta.insert("offset".to_string(), Value::from(offset.to_string()));
        map.insert(leaf.to_string(), Value::Object(meta));

        payload_chunks.push(content.as_slice());
        offset += content.len() as u64;
    }

    let header_json =
        serde_json::to_vec(&root).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let padding = (4 - (header_json.len() % 4)) % 4;
    let padded_len = header_json.len() + padding;
    let header_json_u32 = u32::try_from(header_json.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ASAR header JSON exceeds u32"))?;
    let pickle_size = u32::try_from(4 + padded_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ASAR pickle size exceeds u32"))?;
    let outer_size = 4u32.checked_add(pickle_size).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ASAR outer size exceeds u32")
    })?;

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = File::create(out_path)?;
    f.write_all(&4u32.to_le_bytes())?;
    f.write_all(&outer_size.to_le_bytes())?;
    f.write_all(&pickle_size.to_le_bytes())?;
    f.write_all(&header_json_u32.to_le_bytes())?;
    f.write_all(&header_json)?;
    if padding > 0 {
        f.write_all(&vec![0u8; padding])?;
    }
    for chunk in payload_chunks {
        f.write_all(chunk)?;
    }
    Ok(())
}
