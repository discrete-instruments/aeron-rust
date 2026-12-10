use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

const MAX_SCHEMA_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_XML_NODES: u32 = 65_536;
const MAX_SBE_NESTING_DEPTH: usize = 32;
const MAX_SBE_EXPANDED_ITEMS: usize = 1_048_576;
const MAX_CONSTANT_CHAR_ARRAY_LEN: usize = u16::MAX as usize;
const MAX_SBE_NAME_LEN: usize = 256;
const MAX_MANIFEST_LINES: usize = 4_096;

pub(crate) fn open_nofollow_nonblock_regular(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
        ))]
        const NOFOLLOW_NONBLOCK: i32 = 0x20000 | 0x0800;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const NOFOLLOW_NONBLOCK: i32 = 0x10000 | 0x0800;
        #[cfg(not(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            )
        )))]
        const NOFOLLOW_NONBLOCK: i32 = 0;
        if NOFOLLOW_NONBLOCK != 0 {
            opts.custom_flags(NOFOLLOW_NONBLOCK);
        }
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

fn validate_sbe_ident_len(value: &str, kind: &str) -> Result<(), String> {
    if value.len() > MAX_SBE_NAME_LEN {
        return Err(format!(
            "SBE {kind} exceeds max length ({} > {MAX_SBE_NAME_LEN})",
            value.len()
        ));
    }
    Ok(())
}

fn consume_schema_budget(budget: &mut usize, cost: usize, ctx: &str) -> Result<(), String> {
    if cost > *budget {
        return Err(format!(
            "SBE schema item budget ({MAX_SBE_EXPANDED_ITEMS}) exceeded while parsing {ctx}"
        ));
    }
    *budget -= cost;
    Ok(())
}

fn read_bounded_schema_file(
    canon_root: &Path,
    path: &Path,
    kind: &str,
    remaining_bytes: &mut u64,
) -> Result<(PathBuf, String), String> {
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("failed to read {kind} {}: {e}", path.display()))?;
    if !canon.starts_with(canon_root) {
        return Err(format!(
            "{kind} '{}' escapes resources directory '{}'",
            path.display(),
            canon_root.display()
        ));
    }
    let file = open_nofollow_nonblock_regular(&canon)
        .map_err(|e| format!("failed to open {kind} {}: {e}", canon.display()))?;
    let cap = (*remaining_bytes).min(MAX_SCHEMA_FILE_BYTES);
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {kind} {}: {e}", canon.display()))?;
    let read_len = buf.len() as u64;
    if read_len > cap {
        return Err(format!(
            "{kind} '{}' exceeds maximum allowed size (> {cap} bytes)",
            canon.display(),
        ));
    }
    *remaining_bytes = remaining_bytes.saturating_sub(read_len);
    let text = String::from_utf8(buf)
        .map_err(|e| format!("invalid UTF-8 in {kind} {}: {e}", canon.display()))?;
    Ok((canon, text))
}

pub fn is_raw_bytes_encoding(enc: Option<&str>) -> bool {
    match enc {
        Some(c) => {
            let t = c.trim();
            t.is_empty() || t.eq_ignore_ascii_case("null")
        }
        None => false,
    }
}

pub fn is_ascii_encoding(enc: Option<&str>) -> bool {
    match enc {
        Some(c) => {
            let t = c.trim();
            t.eq_ignore_ascii_case("US-ASCII")
                || t.eq_ignore_ascii_case("ASCII")
                || t.eq_ignore_ascii_case("US_ASCII")
        }
        None => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    LittleEndian,
    BigEndian,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimitiveKind {
    Char,
    Int8,
    Uint8,
    Int16,
    Uint16,
    Int32,
    Uint32,
    Int64,
    Uint64,
    Float,
    Double,
}

impl PrimitiveKind {
    pub fn from_sbe_name(s: &str) -> Option<Self> {
        match s {
            "char" => Some(Self::Char),
            "int8" => Some(Self::Int8),
            "uint8" => Some(Self::Uint8),
            "int16" => Some(Self::Int16),
            "uint16" => Some(Self::Uint16),
            "int32" => Some(Self::Int32),
            "uint32" => Some(Self::Uint32),
            "int64" => Some(Self::Int64),
            "uint64" => Some(Self::Uint64),
            "float" => Some(Self::Float),
            "double" => Some(Self::Double),
            _ => None,
        }
    }

    pub fn byte_len(self) -> usize {
        match self {
            Self::Char | Self::Int8 | Self::Uint8 => 1,
            Self::Int16 | Self::Uint16 => 2,
            Self::Int32 | Self::Uint32 | Self::Float => 4,
            Self::Int64 | Self::Uint64 | Self::Double => 8,
        }
    }

    pub fn rust_ident(self) -> &'static str {
        match self {
            Self::Char | Self::Uint8 => "u8",
            Self::Int8 => "i8",
            Self::Int16 => "i16",
            Self::Uint16 => "u16",
            Self::Int32 => "i32",
            Self::Uint32 => "u32",
            Self::Int64 => "i64",
            Self::Uint64 => "u64",
            Self::Float => "f32",
            Self::Double => "f64",
        }
    }

    pub fn is_integer(self) -> bool {
        !matches!(self, Self::Float | Self::Double)
    }

    pub fn is_unsigned_integer(self) -> bool {
        matches!(self, Self::Uint8 | Self::Uint16 | Self::Uint32 | Self::Uint64)
    }

    pub fn default_range_and_null(self) -> (Option<i128>, Option<i128>, Option<i128>) {
        match self {
            Self::Char => (Some(0x20), Some(0x7e), Some(0)),
            Self::Int8 => (Some(-127), Some(127), Some(-128)),
            Self::Uint8 => (Some(0), Some(254), Some(255)),
            Self::Int16 => (Some(-32767), Some(32767), Some(-32768)),
            Self::Uint16 => (Some(0), Some(65534), Some(65535)),
            Self::Int32 => (
                Some(-(i32::MAX as i128)),
                Some(i32::MAX as i128),
                Some(i32::MIN as i128),
            ),
            Self::Uint32 => (Some(0), Some((u32::MAX - 1) as i128), Some(u32::MAX as i128)),
            Self::Int64 => (
                Some(-(i64::MAX as i128)),
                Some(i64::MAX as i128),
                Some(i64::MIN as i128),
            ),
            Self::Uint64 => (Some(0), Some((u64::MAX - 1) as i128), Some(u64::MAX as i128)),
            Self::Float | Self::Double => (None, None, None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Required,
    Optional,
    Constant,
}

#[derive(Debug, Clone)]
pub struct PrimitiveTypeDef {
    pub name: String,
    pub primitive: PrimitiveKind,
    pub length: usize,
    pub presence: Presence,
    pub const_value: Option<String>,
    pub character_encoding: Option<String>,
    pub min_value: Option<i128>,
    pub max_value: Option<i128>,
    pub null_value: Option<i128>,
}

impl PrimitiveTypeDef {
    pub fn byte_len(&self) -> usize {
        if self.presence == Presence::Constant {
            0
        } else {
            self.primitive.byte_len() * self.length
        }
    }

    pub fn effective_min(&self) -> Option<i128> {
        self.min_value.or_else(|| self.primitive.default_range_and_null().0)
    }

    pub fn effective_max(&self) -> Option<i128> {
        self.max_value.or_else(|| self.primitive.default_range_and_null().1)
    }

    pub fn effective_null(&self) -> Option<i128> {
        self.null_value.or_else(|| self.primitive.default_range_and_null().2)
    }

    pub fn is_char_text(&self) -> bool {
        self.primitive == PrimitiveKind::Char
            && !is_raw_bytes_encoding(self.character_encoding.as_deref())
    }

    pub fn is_ascii_char_text(&self) -> bool {
        self.primitive == PrimitiveKind::Char
            && (self.character_encoding.is_none()
                || is_ascii_encoding(self.character_encoding.as_deref()))
    }

    pub fn constant_padded_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        self.constant_padded_bytes_with_presence(self.presence)
    }

    pub fn constant_padded_bytes_with_presence(
        &self,
        effective_presence: Presence,
    ) -> Result<Option<Vec<u8>>, String> {
        if effective_presence != Presence::Constant || self.primitive != PrimitiveKind::Char {
            return Ok(None);
        }
        if self.length > MAX_CONSTANT_CHAR_ARRAY_LEN {
            return Err(format!(
                "constant char type '{}' length {} exceeds maximum ({MAX_CONSTANT_CHAR_ARRAY_LEN})",
                self.name, self.length
            ));
        }
        let cv = self
            .const_value
            .as_deref()
            .ok_or_else(|| format!("constant char type '{}' missing value", self.name))?;
        if cv.len() > self.length {
            return Err(format!(
                "char constant '{cv}' exceeds length {} in type '{}'",
                self.length, self.name
            ));
        }
        if self.is_ascii_char_text() && !cv.is_ascii() {
            return Err(format!(
                "non-ASCII char constant '{cv}' in US-ASCII type '{}'",
                self.name
            ));
        }
        let mut out = vec![0u8; self.length];
        out[..cv.len()].copy_from_slice(cv.as_bytes());
        Ok(Some(out))
    }
}

#[derive(Debug, Clone)]
pub struct EnumCase {
    pub name: String,
    pub value: i128,
}

#[derive(Debug, Clone)]
pub struct EnumDef {
    pub name: String,
    pub encoding: PrimitiveKind,
    pub null_value: Option<i128>,
    pub cases: Vec<EnumCase>,
}

#[derive(Debug, Clone)]
pub struct BitChoice {
    pub name: String,
    pub bit_index: u32,
}

#[derive(Debug, Clone)]
pub struct SetDef {
    pub name: String,
    pub encoding: PrimitiveKind,
    pub choices: Vec<BitChoice>,
}

#[derive(Debug, Clone)]
pub struct CompositeField {
    pub name: String,
    pub offset: usize,
    pub presence: Presence,
    pub const_enum_value: Option<i128>,
    pub kind: TypeRef,
}

#[derive(Debug, Clone)]
pub struct CompositeDef {
    pub package: String,
    pub name: String,
    pub byte_len: usize,
    pub fields: Vec<CompositeField>,
}

#[derive(Debug, Clone)]
pub enum TypeRef {
    Primitive(Arc<PrimitiveTypeDef>),
    Enum(Arc<EnumDef>),
    Set(Arc<SetDef>),
    Composite(Arc<CompositeDef>),
}

impl TypeRef {
    pub fn byte_len(&self) -> usize {
        match self {
            Self::Primitive(p) => p.byte_len(),
            Self::Enum(e) => e.encoding.byte_len(),
            Self::Set(s) => s.encoding.byte_len(),
            Self::Composite(c) => c.byte_len,
        }
    }

    pub fn intrinsic_presence(&self) -> Presence {
        match self {
            Self::Primitive(p) => p.presence,
            _ => Presence::Required,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderFieldLayout {
    pub offset: usize,
    pub kind: PrimitiveKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageHeaderLayout {
    pub name: String,
    pub byte_len: usize,
    pub byte_order: ByteOrder,
    pub block_length: HeaderFieldLayout,
    pub template_id: HeaderFieldLayout,
    pub schema_id: HeaderFieldLayout,
    pub version: HeaderFieldLayout,
}

impl MessageHeaderLayout {
    pub fn standard(byte_order: ByteOrder) -> Self {
        Self {
            name: "messageHeader".to_string(),
            byte_len: 8,
            byte_order,
            block_length: HeaderFieldLayout {
                offset: 0,
                kind: PrimitiveKind::Uint16,
            },
            template_id: HeaderFieldLayout {
                offset: 2,
                kind: PrimitiveKind::Uint16,
            },
            schema_id: HeaderFieldLayout {
                offset: 4,
                kind: PrimitiveKind::Uint16,
            },
            version: HeaderFieldLayout {
                offset: 6,
                kind: PrimitiveKind::Uint16,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct MessageField {
    pub name: String,
    pub id: u16,
    pub offset: usize,
    pub since_version: u16,
    pub presence: Presence,
    pub const_enum_value: Option<i128>,
    pub ty: TypeRef,
}

#[derive(Debug, Clone)]
pub struct GroupField {
    pub name: String,
    pub id: u16,
    pub since_version: u16,
    pub block_length: usize,
    pub dim_byte_len: usize,
    pub block_len_offset: usize,
    pub block_len_kind: PrimitiveKind,
    pub num_in_group_offset: usize,
    pub num_in_group_kind: PrimitiveKind,
    pub fields: Vec<MessageField>,
    pub groups: Vec<GroupField>,
    pub data_fields: Vec<DataField>,
}

#[derive(Debug, Clone)]
pub struct DataField {
    pub name: String,
    pub id: u16,
    pub since_version: u16,
    pub length_type: PrimitiveKind,
    pub character_encoding: Option<String>,
}

impl DataField {
    pub fn is_text(&self) -> bool {
        self.character_encoding.is_some()
            && !is_raw_bytes_encoding(self.character_encoding.as_deref())
    }
}

#[derive(Debug, Clone)]
pub struct MessageSchema {
    pub fqn: String,
    pub package: String,
    pub name: String,
    pub id: u16,
    pub schema_id: u16,
    pub version: u16,
    pub block_length: usize,
    pub byte_order: ByteOrder,
    pub header_layout: MessageHeaderLayout,
    pub fields: Vec<MessageField>,
    pub groups: Vec<GroupField>,
    pub data_fields: Vec<DataField>,
}

#[derive(Debug, Clone)]
pub struct SchemaRegistry {
    pub messages: BTreeMap<String, MessageSchema>,
    pub watched_files: Vec<PathBuf>,
}

impl SchemaRegistry {
    pub fn load_from_manifest(
        manifest_dir: &Path,
        resources_dir: &str,
        manifest_file: &str,
    ) -> Result<Self, String> {
        Self::load_from_manifests(manifest_dir, &[resources_dir.to_string()], manifest_file)
    }

    pub fn load_from_manifests(
        manifest_dir: &Path,
        resources_dirs: &[String],
        manifest_file: &str,
    ) -> Result<Self, String> {
        if resources_dirs.is_empty() {
            return Err("SBE resources_dirs must contain at least one directory".to_string());
        }
        let is_non_relative = |p: &Path| {
            p.is_absolute()
                || p.has_root()
                || p.components()
                    .any(|c| matches!(c, Component::RootDir | Component::Prefix(_) | Component::ParentDir))
        };
        if is_non_relative(Path::new(manifest_file)) {
            return Err(format!(
                "manifest path '{manifest_file}' must be relative without '..'"
            ));
        }

        let canon_manifest = std::fs::canonicalize(manifest_dir).map_err(|e| {
            format!(
                "failed to resolve manifest directory {}: {e}",
                manifest_dir.display()
            )
        })?;
        struct ResolvedRoot {
            res_root: PathBuf,
            canon_root: PathBuf,
        }
        let mut roots = Vec::with_capacity(resources_dirs.len());
        for resources_dir in resources_dirs {
            let res_root = if Path::new(resources_dir).is_absolute() {
                PathBuf::from(resources_dir)
            } else {
                manifest_dir.join(resources_dir)
            };
            let canon_root = std::fs::canonicalize(&res_root).map_err(|e| {
                format!(
                    "failed to resolve SBE resources dir {}: {e}",
                    res_root.display()
                )
            })?;
            if !canon_root.starts_with(&canon_manifest) {
                return Err(format!(
                    "SBE resources directory '{}' escapes manifest directory '{}'",
                    resources_dir,
                    canon_manifest.display()
                ));
            }
            roots.push(ResolvedRoot {
                res_root,
                canon_root,
            });
        }

        let mut remaining_bytes = MAX_SCHEMA_FILE_BYTES;
        let mut manifest_roots: Vec<(&ResolvedRoot, PathBuf, String)> = Vec::new();
        for r in &roots {
            let candidate = r.res_root.join(manifest_file);
            if candidate.symlink_metadata().is_ok() {
                let (canon_manifest_file, text) = read_bounded_schema_file(
                    &r.canon_root,
                    &candidate,
                    "SBE schema manifest",
                    &mut remaining_bytes,
                )?;
                manifest_roots.push((r, canon_manifest_file, text));
            }
        }
        if manifest_roots.is_empty() {
            // Trigger standard bounded read error on first root for clear path message.
            let first = &roots[0];
            let candidate = first.res_root.join(manifest_file);
            read_bounded_schema_file(
                &first.canon_root,
                &candidate,
                "SBE schema manifest",
                &mut remaining_bytes,
            )?;
        }

        let mut watched_files = Vec::new();
        let mut seen_watched: HashSet<PathBuf> = HashSet::new();
        let mut seen_xml_paths: HashSet<PathBuf> = HashSet::new();
        let mut seen_manifest_entries: HashSet<(usize, String)> = HashSet::new();
        let mut manifest_entry_count = 0usize;
        let mut shared_budget = MAX_SBE_EXPANDED_ITEMS;
        let mut messages = BTreeMap::new();
        let mut seen_ids: BTreeSet<(u16, u16)> = BTreeSet::new();

        for (root_idx, (primary_root, manifest_path, manifest_text)) in
            manifest_roots.into_iter().enumerate()
        {
            if seen_watched.insert(manifest_path.clone()) {
                watched_files.push(manifest_path);
            }

            for (line_no, raw_line) in manifest_text.lines().enumerate() {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                manifest_entry_count += 1;
                if manifest_entry_count > MAX_MANIFEST_LINES {
                    return Err(format!(
                        "SBE schema manifest entries exceed maximum ({MAX_MANIFEST_LINES})"
                    ));
                }
                if !seen_manifest_entries.insert((root_idx, trimmed.to_string())) {
                    continue;
                }
                let rel = Path::new(trimmed);
                if is_non_relative(rel) {
                    return Err(format!(
                        "manifest line {} ('{trimmed}') must be relative without '..'",
                        line_no + 1
                    ));
                }
                let root = std::iter::once(primary_root)
                    .chain(roots.iter())
                    .find(|r| r.res_root.join(rel).symlink_metadata().is_ok())
                    .unwrap_or(primary_root);
                let xml_path = root.res_root.join(rel);
                let canon_xml = std::fs::canonicalize(&xml_path)
                    .map_err(|e| format!("failed to read SBE schema {}: {e}", xml_path.display()))?;
                if !canon_xml.starts_with(&root.canon_root) {
                    return Err(format!(
                        "SBE schema '{}' escapes resources directory '{}'",
                        xml_path.display(),
                        root.canon_root.display()
                    ));
                }
                if !seen_xml_paths.insert(canon_xml.clone()) {
                    continue;
                }
                let (canon_file, xml_text) = read_bounded_schema_file(
                    &root.canon_root,
                    &canon_xml,
                    "SBE schema",
                    &mut remaining_bytes,
                )?;
                parse_schema_xml_with_budget(&xml_text, &mut messages, &mut shared_budget)?;
                if seen_watched.insert(canon_file.clone()) {
                    watched_files.push(canon_file);
                }
            }
        }

        for msg in messages.values() {
            if !seen_ids.insert((msg.schema_id, msg.id)) {
                return Err(format!(
                    "duplicate SBE message id {} in schema_id {} ('{}')",
                    msg.id, msg.schema_id, msg.fqn
                ));
            }
        }

        Ok(Self {
            messages,
            watched_files,
        })
    }

    pub fn lookup_message(&self, fqn: &str) -> Result<&MessageSchema, String> {
        self.messages.get(fqn).ok_or_else(|| {
            let available: Vec<&str> = self.messages.keys().map(|k| k.as_str()).collect();
            format!(
                "SBE message '{fqn}' not found in any schema from manifest (available: {})",
                available.join(", ")
            )
        })
    }
}

pub fn parse_schema_xml(
    xml: &str,
    out_messages: &mut BTreeMap<String, MessageSchema>,
) -> Result<(), String> {
    let mut budget = MAX_SBE_EXPANDED_ITEMS;
    parse_schema_xml_with_budget(xml, out_messages, &mut budget)
}

fn parse_schema_xml_with_budget(
    xml: &str,
    out_messages: &mut BTreeMap<String, MessageSchema>,
    budget: &mut usize,
) -> Result<(), String> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            nodes_limit: MAX_XML_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| format!("failed to parse SBE XML schema: {e}"))?;
    let root = doc.root_element();
    let package = root.attribute("package").unwrap_or("default").trim();
    validate_sbe_ident_len(package, "package")?;
    let schema_id: u16 = parse_opt_attr::<u16>(root, "id", "messageSchema")?.unwrap_or(1);
    let version: u16 = parse_opt_attr::<u16>(root, "version", "messageSchema")?.unwrap_or(0);
    let byte_order = match root.attribute("byteOrder") {
        None | Some("littleEndian") => ByteOrder::LittleEndian,
        Some("bigEndian") => ByteOrder::BigEndian,
        Some(other) => return Err(format!("unknown byteOrder '{other}' on messageSchema")),
    };

    let mut types: BTreeMap<String, TypeRef> = builtin_primitives();
    let mut type_depths: BTreeMap<String, usize> = BTreeMap::new();
    let mut type_expanded_counts: BTreeMap<String, usize> = BTreeMap::new();
    for child in root.children().filter(|n| n.is_element() && n.tag_name().name() == "types") {
        parse_types_block(
            package,
            child,
            &mut types,
            &mut type_depths,
            &mut type_expanded_counts,
            budget,
        )?;
    }

    let header_layout = match root.attribute("headerType") {
        Some(ht) => parse_header_layout(ht, byte_order, &types)?,
        None if types.contains_key("messageHeader") => {
            parse_header_layout("messageHeader", byte_order, &types)?
        }
        None => MessageHeaderLayout::standard(byte_order),
    };

    let mut seen_msg_ids = BTreeSet::new();
    for node in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "message")
    {
        let name = node
            .attribute("name")
            .ok_or_else(|| "SBE message missing 'name'".to_string())?
            .to_string();
        validate_sbe_ident_len(&name, "message name")?;
        let msg_ctx = format!("SBE message '{name}'");
        let id: u16 = node
            .attribute("id")
            .ok_or_else(|| format!("{msg_ctx} missing 'id'"))?
            .parse()
            .map_err(|_| format!("invalid id for {msg_ctx}"))?;
        if !seen_msg_ids.insert(id) {
            return Err(format!(
                "duplicate SBE message id {id} in schema package '{package}'"
            ));
        }
        let explicit_block_len = parse_opt_attr::<usize>(node, "blockLength", &msg_ctx)?;

        let (fields, groups, data_fields, computed_block_len) = parse_member_sequence(
            node,
            &types,
            &type_depths,
            &type_expanded_counts,
            0,
            budget,
        )?;
        let block_length = validate_block_length(explicit_block_len, computed_block_len, &msg_ctx)?;
        let fqn = format!("{package}.{name}");
        if out_messages.contains_key(&fqn) {
            return Err(format!("duplicate SBE message definition '{fqn}'"));
        }
        out_messages.insert(
            fqn.clone(),
            MessageSchema {
                fqn,
                package: package.to_string(),
                name,
                id,
                schema_id,
                version,
                block_length,
                byte_order,
                header_layout: header_layout.clone(),
                fields,
                groups,
                data_fields,
            },
        );
    }

    Ok(())
}

fn resolve_enum_value_ref(value_ref: &str, edef: &EnumDef, ctx: &str) -> Result<i128, String> {
    let mut parts = value_ref.split('.');
    let enum_name = parts.next().unwrap_or("");
    let case_name = parts.next().unwrap_or("");
    if enum_name.is_empty() || case_name.is_empty() || parts.next().is_some() {
        return Err(format!(
            "invalid valueRef '{value_ref}' on {ctx}; expected 'EnumName.ValidValue'"
        ));
    }
    if enum_name != edef.name {
        return Err(format!(
            "valueRef '{value_ref}' on {ctx} references enum '{enum_name}' instead of '{}'",
            edef.name
        ));
    }
    edef.cases
        .iter()
        .find(|c| c.name == case_name)
        .map(|c| c.value)
        .ok_or_else(|| {
            format!(
                "valueRef '{value_ref}' on {ctx} references unknown validValue '{case_name}' on enum '{}'",
                edef.name
            )
        })
}

type ParsedMemberSequence = (Vec<MessageField>, Vec<GroupField>, Vec<DataField>, usize);

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemberSection {
    Fields,
    Groups,
    Data,
}

fn parse_member_sequence(
    parent: roxmltree::Node,
    types: &BTreeMap<String, TypeRef>,
    type_depths: &BTreeMap<String, usize>,
    type_expanded_counts: &BTreeMap<String, usize>,
    depth: usize,
    budget: &mut usize,
) -> Result<ParsedMemberSequence, String> {
    if depth > MAX_SBE_NESTING_DEPTH {
        return Err(format!(
            "SBE member/group nesting depth exceeds limit ({MAX_SBE_NESTING_DEPTH})"
        ));
    }
    let mut fields = Vec::new();
    let mut groups = Vec::new();
    let mut data_fields = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut section = MemberSection::Fields;
    let mut cursor = 0usize;
    let mut max_end = 0usize;

    for child in parent.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "field" => {
                if section != MemberSection::Fields {
                    return Err("SBE <field> must precede <group> and <data> elements".to_string());
                }
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "field missing 'name'".to_string())?
                    .to_string();
                validate_sbe_ident_len(&name, "field name")?;
                let ctx = format!("field '{name}'");
                if !seen_names.insert(name.clone()) {
                    return Err(format!("duplicate member name '{name}' on {ctx}"));
                }
                let ty_name = child
                    .attribute("type")
                    .ok_or_else(|| format!("{ctx} missing 'type'"))?;
                let cost = type_expanded_counts.get(ty_name).copied().unwrap_or(1);
                consume_schema_budget(budget, cost, &ctx)?;
                let id: u16 = parse_opt_attr::<u16>(child, "id", &ctx)?.unwrap_or(0);
                let ty = types
                    .get(ty_name)
                    .ok_or_else(|| format!("unknown type '{ty_name}' on {ctx}"))?
                    .clone();
                if let Some(&ty_depth) = type_depths.get(ty_name) {
                    if depth + ty_depth > MAX_SBE_NESTING_DEPTH {
                        return Err(format!(
                            "SBE nesting depth exceeds limit ({MAX_SBE_NESTING_DEPTH}) at {ctx}"
                        ));
                    }
                }
                if matches!(&ty, TypeRef::Primitive(p) if p.length == 0) {
                    return Err(format!(
                        "zero-length primitive type '{ty_name}' is not allowed on message {ctx}"
                    ));
                }
                let (presence, const_enum_value) =
                    resolve_member_presence(child, &ty, &ctx, true)?;
                let since_version: u16 =
                    parse_opt_attr::<u16>(child, "sinceVersion", &ctx)?.unwrap_or(0);
                let offset = parse_opt_attr::<usize>(child, "offset", &ctx)?.unwrap_or(cursor);
                let size = if presence == Presence::Constant {
                    0
                } else {
                    ty.byte_len()
                };
                cursor = offset
                    .checked_add(size)
                    .ok_or_else(|| format!("offset overflow on {ctx}"))?;
                max_end = max_end.max(cursor);
                fields.push(MessageField {
                    name,
                    id,
                    offset,
                    since_version,
                    presence,
                    const_enum_value,
                    ty,
                });
            }
            "group" => {
                if section == MemberSection::Data {
                    return Err("SBE <group> must precede <data> elements".to_string());
                }
                section = MemberSection::Groups;
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "group missing 'name'".to_string())?
                    .to_string();
                validate_sbe_ident_len(&name, "group name")?;
                let ctx = format!("group '{name}'");
                if !seen_names.insert(name.clone()) {
                    return Err(format!("duplicate member name '{name}' on {ctx}"));
                }
                consume_schema_budget(budget, 1, &ctx)?;
                let id: u16 = parse_opt_attr::<u16>(child, "id", &ctx)?.unwrap_or(0);
                let since_version: u16 =
                    parse_opt_attr::<u16>(child, "sinceVersion", &ctx)?.unwrap_or(0);
                let (
                    dim_byte_len,
                    block_len_offset,
                    block_len_kind,
                    num_in_group_offset,
                    num_in_group_kind,
                ) = parse_group_dimension(child.attribute("dimensionType"), &name, types)?;
                let (gf, gg, gd, g_len) = parse_member_sequence(
                    child,
                    types,
                    type_depths,
                    type_expanded_counts,
                    depth + 1,
                    budget,
                )?;
                let explicit_block_len = parse_opt_attr::<usize>(child, "blockLength", &ctx)?;
                let block_length = validate_block_length(explicit_block_len, g_len, &ctx)?;
                if !fits_primitive(block_length as i128, block_len_kind) {
                    return Err(format!(
                        "group '{name}' blockLength {block_length} overflows dimension blockLength type {:?}",
                        block_len_kind
                    ));
                }
                groups.push(GroupField {
                    name,
                    id,
                    since_version,
                    block_length,
                    dim_byte_len,
                    block_len_offset,
                    block_len_kind,
                    num_in_group_offset,
                    num_in_group_kind,
                    fields: gf,
                    groups: gg,
                    data_fields: gd,
                });
            }
            "data" => {
                section = MemberSection::Data;
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "data field missing 'name'".to_string())?
                    .to_string();
                validate_sbe_ident_len(&name, "data name")?;
                let ctx = format!("data field '{name}'");
                if !seen_names.insert(name.clone()) {
                    return Err(format!("duplicate member name '{name}' on {ctx}"));
                }
                consume_schema_budget(budget, 1, &ctx)?;
                let id: u16 = parse_opt_attr::<u16>(child, "id", &ctx)?.unwrap_or(0);
                let since_version: u16 =
                    parse_opt_attr::<u16>(child, "sinceVersion", &ctx)?.unwrap_or(0);
                let ty_name = child
                    .attribute("type")
                    .ok_or_else(|| format!("{ctx} missing 'type'"))?;
                let (length_type, composite_charset) =
                    resolve_var_data_type(ty_name, types, &name)?;
                let character_encoding = child
                    .attribute("characterEncoding")
                    .map(|s| s.to_string())
                    .or(composite_charset);
                if let Some(ref enc) = character_encoding {
                    validate_sbe_ident_len(enc, "characterEncoding")?;
                }
                data_fields.push(DataField {
                    name,
                    id,
                    since_version,
                    length_type,
                    character_encoding,
                });
            }
            _ => {}
        }
    }

    Ok((fields, groups, data_fields, max_end))
}

fn resolve_member_presence(
    node: roxmltree::Node<'_, '_>,
    ty: &TypeRef,
    ctx: &str,
    reject_value_ref_if_not_constant: bool,
) -> Result<(Presence, Option<i128>), String> {
    let explicit_presence = node
        .attribute("presence")
        .map(|raw| parse_presence(Some(raw), ctx))
        .transpose()?;
    let intrinsic = ty.intrinsic_presence();
    let presence = match (explicit_presence, intrinsic) {
        (Some(ep), Presence::Constant) if ep != Presence::Constant => {
            return Err(format!(
                "{ctx} cannot override constant presence with '{ep:?}'"
            ));
        }
        (Some(ep), _) => ep,
        (None, intrinsic) => intrinsic,
    };
    let mut const_enum_value = None;
    if presence == Presence::Constant {
        match ty {
            TypeRef::Primitive(p) => {
                let cv = p
                    .const_value
                    .as_deref()
                    .ok_or_else(|| format!("constant {ctx} without a constant value"))?;
                if p.length > 1 && p.primitive != PrimitiveKind::Char {
                    return Err(format!(
                        "constant non-char array is not supported on {ctx}"
                    ));
                }
                validate_primitive_constant(
                    ctx,
                    p.primitive,
                    p.length,
                    p.character_encoding.as_deref(),
                    cv,
                )?;
                if p.length > 1 {
                    p.constant_padded_bytes_with_presence(Presence::Constant)?;
                }
            }
            TypeRef::Enum(edef) => {
                let vr = node
                    .attribute("valueRef")
                    .ok_or_else(|| format!("constant enum {ctx} missing 'valueRef' attribute"))?;
                const_enum_value = Some(resolve_enum_value_ref(vr, edef, ctx)?);
            }
            TypeRef::Set(_) | TypeRef::Composite(_) => {
                return Err(format!(
                    "constant presence is not supported on set or composite {ctx}"
                ));
            }
        }
    } else if reject_value_ref_if_not_constant && node.attribute("valueRef").is_some() {
        return Err(format!("'valueRef' on {ctx} requires presence=\"constant\""));
    }
    Ok((presence, const_enum_value))
}

fn resolve_var_data_type(
    ty_name: &str,
    types: &BTreeMap<String, TypeRef>,
    field_name: &str,
) -> Result<(PrimitiveKind, Option<String>), String> {
    let Some(TypeRef::Composite(comp)) = types.get(ty_name) else {
        return Err(format!(
            "unknown or non-composite varData type '{ty_name}' on data field '{field_name}'"
        ));
    };
    let len_field = comp
        .fields
        .iter()
        .find(|f| f.name == "length")
        .ok_or_else(|| {
            format!("varData composite '{ty_name}' on data field '{field_name}' missing 'length' field")
        })?;
    let len_kind = match &len_field.kind {
        TypeRef::Primitive(p)
            if len_field.offset == 0
                && p.primitive.is_unsigned_integer()
                && p.length == 1
                && p.presence != Presence::Constant =>
        {
            p.primitive
        }
        _ => {
            return Err(format!(
                "varData composite '{ty_name}' on data field '{field_name}' invalid 'length' layout"
            ));
        }
    };
    let var_field = comp
        .fields
        .iter()
        .find(|f| f.name == "varData")
        .ok_or_else(|| {
            format!("varData composite '{ty_name}' on data field '{field_name}' missing 'varData' field")
        })?;
    let charset = match &var_field.kind {
        TypeRef::Primitive(vp)
            if var_field.offset == len_kind.byte_len()
                && vp.length == 0
                && vp.presence != Presence::Constant =>
        {
            vp.character_encoding.clone()
        }
        _ => {
            return Err(format!(
                "varData composite '{ty_name}' on data field '{field_name}' invalid 'varData' layout"
            ));
        }
    };
    Ok((len_kind, charset))
}

fn parse_types_block(
    package: &str,
    block: roxmltree::Node,
    types: &mut BTreeMap<String, TypeRef>,
    type_depths: &mut BTreeMap<String, usize>,
    type_expanded_counts: &mut BTreeMap<String, usize>,
    budget: &mut usize,
) -> Result<(), String> {
    for node in block.children().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "type" => {
                consume_schema_budget(budget, 1, "<type>")?;
                let p = parse_primitive_node(node)?;
                type_expanded_counts.insert(p.name.clone(), 1);
                types.insert(p.name.clone(), TypeRef::Primitive(Arc::new(p)));
            }
            "enum" => {
                consume_schema_budget(budget, 1, "<enum>")?;
                let e = parse_enum_node(node, types)?;
                type_expanded_counts.insert(e.name.clone(), 1);
                types.insert(e.name.clone(), TypeRef::Enum(Arc::new(e)));
            }
            "set" => {
                consume_schema_budget(budget, 1, "<set>")?;
                let s = parse_set_node(node, types)?;
                type_expanded_counts.insert(s.name.clone(), 1);
                types.insert(s.name.clone(), TypeRef::Set(Arc::new(s)));
            }
            "composite" => {
                let (c, depth, expanded_count) = parse_composite_node(
                    package,
                    node,
                    types,
                    type_depths,
                    type_expanded_counts,
                    0,
                    budget,
                )?;
                let cname = c.name.clone();
                type_depths.insert(cname.clone(), depth);
                type_expanded_counts.insert(cname.clone(), expanded_count);
                types.insert(cname, TypeRef::Composite(Arc::new(c)));
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_primitive_node(node: roxmltree::Node) -> Result<PrimitiveTypeDef, String> {
    let name = node
        .attribute("name")
        .ok_or_else(|| "<type> missing 'name'".to_string())?
        .to_string();
    validate_sbe_ident_len(&name, "<type> name")?;
    let ctx = format!("<type '{name}'>");
    let prim_str = node
        .attribute("primitiveType")
        .ok_or_else(|| format!("{ctx} missing 'primitiveType'"))?;
    let primitive = PrimitiveKind::from_sbe_name(prim_str)
        .ok_or_else(|| format!("unknown primitiveType '{prim_str}' in '{name}'"))?;
    let length = parse_opt_attr::<usize>(node, "length", &ctx)?.unwrap_or(1);
    primitive
        .byte_len()
        .checked_mul(length)
        .ok_or_else(|| format!("byte length overflow for {ctx}"))?;
    let presence = parse_presence(node.attribute("presence"), &ctx)?;
    let const_value = node.text().and_then(|t| {
        if primitive == PrimitiveKind::Char && t == " " {
            Some(" ".to_string())
        } else {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    });
    let character_encoding = node.attribute("characterEncoding").map(|s| s.to_string());
    if let Some(ref enc) = character_encoding {
        validate_sbe_ident_len(enc, "characterEncoding")?;
    }
    if let Some(ref cv) = const_value {
        if cv.len() > MAX_CONSTANT_CHAR_ARRAY_LEN {
            return Err(format!(
                "constant value in {ctx} exceeds maximum length ({MAX_CONSTANT_CHAR_ARRAY_LEN})"
            ));
        }
    }
    if presence == Presence::Constant {
        let cv = const_value
            .as_deref()
            .ok_or_else(|| format!("constant {ctx} missing value"))?;
        validate_primitive_constant(&ctx, primitive, length, character_encoding.as_deref(), cv)?;
    }
    let min_value = parse_opt_attr::<i128>(node, "minValue", &ctx)?;
    let max_value = parse_opt_attr::<i128>(node, "maxValue", &ctx)?;
    let null_value = parse_opt_attr::<i128>(node, "nullValue", &ctx)?;
    for (attr, val) in [
        ("minValue", min_value),
        ("maxValue", max_value),
        ("nullValue", null_value),
    ] {
        if let Some(v) = val {
            if !primitive.is_integer() || !fits_primitive(v, primitive) {
                return Err(format!("{attr}={v} out of range for {ctx}"));
            }
        }
    }
    let def = PrimitiveTypeDef {
        name,
        primitive,
        length,
        presence,
        const_value,
        character_encoding,
        min_value,
        max_value,
        null_value,
    };
    if primitive.is_integer() {
        if let (Some(mn), Some(mx)) = (def.effective_min(), def.effective_max()) {
            if mn > mx {
                return Err(format!(
                    "effective minValue ({mn}) > maxValue ({mx}) on {ctx}"
                ));
            }
        }
    }
    Ok(def)
}

fn validate_primitive_constant(
    ctx: &str,
    primitive: PrimitiveKind,
    length: usize,
    character_encoding: Option<&str>,
    cv: &str,
) -> Result<(), String> {
    if primitive == PrimitiveKind::Char && length > MAX_CONSTANT_CHAR_ARRAY_LEN {
        return Err(format!(
            "constant char {ctx} length {length} exceeds maximum ({MAX_CONSTANT_CHAR_ARRAY_LEN})"
        ));
    }
    match primitive {
        PrimitiveKind::Char => {
            if length <= 1 && cv.len() != 1 {
                return Err(format!("invalid char constant '{cv}' in {ctx}"));
            } else if length > 1 && cv.len() > length {
                return Err(format!(
                    "char constant '{cv}' exceeds length {length} in {ctx}"
                ));
            }
            if (character_encoding.is_none() || is_ascii_encoding(character_encoding))
                && !cv.is_ascii()
            {
                return Err(format!("non-ASCII char constant '{cv}' in {ctx}"));
            }
        }
        PrimitiveKind::Float => {
            if !cv.parse::<f32>().is_ok_and(f32::is_finite) {
                return Err(format!("invalid or non-finite float constant '{cv}' in {ctx}"));
            }
        }
        PrimitiveKind::Double => {
            if !cv.parse::<f64>().is_ok_and(f64::is_finite) {
                return Err(format!("invalid or non-finite double constant '{cv}' in {ctx}"));
            }
        }
        _ => {
            let parsed = cv
                .parse::<i128>()
                .map_err(|_| format!("invalid integer constant '{cv}' in {ctx}"))?;
            if !fits_primitive(parsed, primitive) {
                return Err(format!("constant {parsed} out of range for {ctx}"));
            }
        }
    }
    Ok(())
}

fn parse_enum_node(
    node: roxmltree::Node,
    types: &BTreeMap<String, TypeRef>,
) -> Result<EnumDef, String> {
    let name = node
        .attribute("name")
        .ok_or_else(|| "<enum> missing 'name'".to_string())?
        .to_string();
    validate_sbe_ident_len(&name, "<enum> name")?;
    let ctx = format!("enum '{name}'");
    let enc_str = node
        .attribute("encodingType")
        .ok_or_else(|| format!("{ctx} missing 'encodingType'"))?;
    let encoding = resolve_encoding_primitive(enc_str, types)?;
    if !encoding.is_integer() {
        return Err(format!("non-integer encodingType '{enc_str}' on {ctx}"));
    }
    let explicit_null = parse_opt_attr::<i128>(node, "nullValue", &ctx)?;
    if let Some(nv) = explicit_null {
        if !fits_primitive(nv, encoding) {
            return Err(format!("nullValue={nv} out of range for {ctx}"));
        }
    }
    let null_value = explicit_null.or_else(|| encoding.default_range_and_null().2);
    let mut cases = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_values = BTreeSet::new();
    for vv in node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "validValue")
    {
        let cname = vv
            .attribute("name")
            .ok_or_else(|| format!("validValue in {ctx} missing 'name'"))?
            .to_string();
        validate_sbe_ident_len(&cname, "<validValue> name")?;
        if !seen_names.insert(cname.clone()) {
            return Err(format!("duplicate validValue name '{cname}' in {ctx}"));
        }
        let raw_untrimmed = vv
            .text()
            .ok_or_else(|| format!("missing validValue text in '{name}.{cname}'"))?;
        let raw_txt = if encoding == PrimitiveKind::Char && raw_untrimmed == " " {
            " "
        } else {
            raw_untrimmed.trim()
        };
        let value = if encoding == PrimitiveKind::Char {
            if raw_txt.len() != 1 {
                return Err(format!(
                    "invalid char enum value '{raw_txt}' in '{name}.{cname}'"
                ));
            }
            raw_txt.as_bytes()[0] as i128
        } else {
            let parsed = raw_txt
                .parse::<i128>()
                .map_err(|_| format!("invalid enum value '{raw_txt}' in '{name}.{cname}'"))?;
            if !fits_primitive(parsed, encoding) {
                return Err(format!(
                    "enum value {parsed} out of range for '{name}.{cname}'"
                ));
            }
            parsed
        };
        if !seen_values.insert(value) {
            return Err(format!(
                "duplicate numeric enum value {value} in '{name}.{cname}'"
            ));
        }
        cases.push(EnumCase { name: cname, value });
    }
    Ok(EnumDef {
        name,
        encoding,
        null_value,
        cases,
    })
}

fn parse_set_node(
    node: roxmltree::Node,
    types: &BTreeMap<String, TypeRef>,
) -> Result<SetDef, String> {
    let name = node
        .attribute("name")
        .ok_or_else(|| "<set> missing 'name'".to_string())?
        .to_string();
    validate_sbe_ident_len(&name, "<set> name")?;
    let enc_str = node
        .attribute("encodingType")
        .ok_or_else(|| format!("set '{name}' missing 'encodingType'"))?;
    let encoding = resolve_encoding_primitive(enc_str, types)?;
    if !encoding.is_integer() {
        return Err(format!(
            "non-integer encodingType '{enc_str}' on set '{name}'"
        ));
    }
    let max_bits = (encoding.byte_len() as u32) * 8;
    let mut choices = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_bits = BTreeSet::new();
    for ch in node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "choice")
    {
        let cname = ch
            .attribute("name")
            .ok_or_else(|| format!("choice in set '{name}' missing 'name'"))?
            .to_string();
        validate_sbe_ident_len(&cname, "<choice> name")?;
        if !seen_names.insert(cname.clone()) {
            return Err(format!("duplicate choice name '{cname}' in set '{name}'"));
        }
        let raw_bit = ch
            .text()
            .ok_or_else(|| format!("choice in set '{name}.{cname}' missing bit index"))?
            .trim();
        let bit_index: u32 = raw_bit
            .parse()
            .map_err(|_| format!("invalid bit index in set '{name}.{cname}'"))?;
        if bit_index >= max_bits {
            return Err(format!(
                "bit index {bit_index} out of bounds for {max_bits}-bit set '{name}.{cname}'"
            ));
        }
        if !seen_bits.insert(bit_index) {
            return Err(format!(
                "duplicate bit index {bit_index} in set '{name}.{cname}'"
            ));
        }
        choices.push(BitChoice {
            name: cname,
            bit_index,
        });
    }
    Ok(SetDef {
        name,
        encoding,
        choices,
    })
}

fn parse_composite_node(
    package: &str,
    node: roxmltree::Node,
    types: &BTreeMap<String, TypeRef>,
    type_depths: &BTreeMap<String, usize>,
    type_expanded_counts: &BTreeMap<String, usize>,
    depth: usize,
    budget: &mut usize,
) -> Result<(CompositeDef, usize, usize), String> {
    if depth > MAX_SBE_NESTING_DEPTH {
        return Err(format!(
            "SBE <composite> nesting depth exceeds limit ({MAX_SBE_NESTING_DEPTH})"
        ));
    }
    let name = node
        .attribute("name")
        .ok_or_else(|| "<composite> missing 'name'".to_string())?
        .to_string();
    validate_sbe_ident_len(&name, "<composite> name")?;
    consume_schema_budget(budget, 1, &format!("composite '{name}'"))?;
    let mut fields = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut cursor = 0usize;
    let mut max_end = 0usize;
    let mut max_child_depth = 0usize;
    let mut expanded_count = 1usize;
    for child in node.children().filter(|n| n.is_element()) {
        let (fname, kind, child_depth, child_expanded) = match child.tag_name().name() {
            "type" => {
                consume_schema_budget(budget, 1, &format!("composite '{name}' <type>"))?;
                let p = parse_primitive_node(child)?;
                (p.name.clone(), TypeRef::Primitive(Arc::new(p)), 0, 1usize)
            }
            "enum" => {
                consume_schema_budget(budget, 1, &format!("composite '{name}' <enum>"))?;
                let e = parse_enum_node(child, types)?;
                (e.name.clone(), TypeRef::Enum(Arc::new(e)), 0, 1usize)
            }
            "set" => {
                consume_schema_budget(budget, 1, &format!("composite '{name}' <set>"))?;
                let s = parse_set_node(child, types)?;
                (s.name.clone(), TypeRef::Set(Arc::new(s)), 0, 1usize)
            }
            "composite" => {
                let (c, sub_depth, sub_expanded) = parse_composite_node(
                    package,
                    child,
                    types,
                    type_depths,
                    type_expanded_counts,
                    depth + 1,
                    budget,
                )?;
                (
                    c.name.clone(),
                    TypeRef::Composite(Arc::new(c)),
                    1 + sub_depth,
                    sub_expanded,
                )
            }
            "ref" => {
                let rname = child
                    .attribute("name")
                    .ok_or_else(|| format!("<ref> in composite '{name}' missing 'name'"))?
                    .to_string();
                validate_sbe_ident_len(&rname, "<ref> name")?;
                let rtype = child
                    .attribute("type")
                    .ok_or_else(|| format!("<ref> in composite '{name}' missing 'type'"))?;
                let target = types
                    .get(rtype)
                    .ok_or_else(|| format!("unknown ref type '{rtype}' in composite '{name}'"))?
                    .clone();
                let ref_cost = type_expanded_counts.get(rtype).copied().unwrap_or(1);
                consume_schema_budget(budget, ref_cost, &format!("composite '{name}' <ref '{rname}'>"))?;
                let ref_depth = type_depths.get(rtype).copied().unwrap_or(0);
                if depth + 1 + ref_depth > MAX_SBE_NESTING_DEPTH {
                    return Err(format!(
                        "SBE <ref> nesting depth exceeds limit ({MAX_SBE_NESTING_DEPTH}) in composite '{name}.{rname}'"
                    ));
                }
                (rname, target, 1 + ref_depth, ref_cost)
            }
            _ => continue,
        };
        expanded_count = expanded_count
            .checked_add(child_expanded)
            .filter(|&c| c <= MAX_SBE_EXPANDED_ITEMS)
            .ok_or_else(|| {
                format!(
                    "SBE expanded item count exceeds {MAX_SBE_EXPANDED_ITEMS} in composite '{name}'"
                )
            })?;
        if !seen_names.insert(fname.clone()) {
            return Err(format!("duplicate member name '{fname}' in composite '{name}'"));
        }
        max_child_depth = max_child_depth.max(child_depth);
        let ctx = format!("composite field '{name}.{fname}'");
        let (presence, const_enum_value) =
            resolve_member_presence(child, &kind, &ctx, false)?;
        let offset = parse_opt_attr::<usize>(child, "offset", &ctx)?.unwrap_or(cursor);
        let len = if presence == Presence::Constant {
            0
        } else {
            kind.byte_len()
        };
        cursor = offset
            .checked_add(len)
            .ok_or_else(|| format!("offset overflow on {ctx}"))?;
        max_end = max_end.max(cursor);
        fields.push(CompositeField {
            name: fname,
            offset,
            presence,
            const_enum_value,
            kind,
        });
    }
    Ok((
        CompositeDef {
            package: package.to_string(),
            name,
            byte_len: max_end,
            fields,
        },
        max_child_depth,
        expanded_count,
    ))
}

fn parse_opt_attr<T: std::str::FromStr>(
    node: roxmltree::Node,
    attr: &str,
    ctx: &str,
) -> Result<Option<T>, String> {
    let Some(raw) = node.attribute(attr) else {
        return Ok(None);
    };
    raw.parse::<T>()
        .map(Some)
        .map_err(|_| format!("invalid '{attr}' value '{raw}' on {ctx}"))
}

pub fn fits_primitive(val: i128, kind: PrimitiveKind) -> bool {
    match kind {
        PrimitiveKind::Char | PrimitiveKind::Uint8 => (0..=u8::MAX as i128).contains(&val),
        PrimitiveKind::Int8 => (i8::MIN as i128..=i8::MAX as i128).contains(&val),
        PrimitiveKind::Int16 => (i16::MIN as i128..=i16::MAX as i128).contains(&val),
        PrimitiveKind::Uint16 => (0..=u16::MAX as i128).contains(&val),
        PrimitiveKind::Int32 => (i32::MIN as i128..=i32::MAX as i128).contains(&val),
        PrimitiveKind::Uint32 => (0..=u32::MAX as i128).contains(&val),
        PrimitiveKind::Int64 => (i64::MIN as i128..=i64::MAX as i128).contains(&val),
        PrimitiveKind::Uint64 => (0..=u64::MAX as i128).contains(&val),
        PrimitiveKind::Float | PrimitiveKind::Double => false,
    }
}

fn validate_block_length(
    explicit: Option<usize>,
    computed: usize,
    ctx: &str,
) -> Result<usize, String> {
    let len = match explicit {
        Some(eb) => {
            if eb < computed {
                return Err(format!(
                    "explicit blockLength {eb} smaller than computed {computed} on {ctx}"
                ));
            }
            eb
        }
        None => computed,
    };
    if len > u16::MAX as usize {
        return Err(format!("blockLength {len} exceeds u16::MAX on {ctx}"));
    }
    Ok(len)
}

fn parse_group_dimension(
    dim_attr: Option<&str>,
    group_name: &str,
    types: &BTreeMap<String, TypeRef>,
) -> Result<(usize, usize, PrimitiveKind, usize, PrimitiveKind), String> {
    let dim_name = match dim_attr {
        Some(name) => name,
        None if types.contains_key("groupSizeEncoding") => "groupSizeEncoding",
        None => return Ok((4, 0, PrimitiveKind::Uint16, 2, PrimitiveKind::Uint16)),
    };
    let Some(TypeRef::Composite(comp)) = types.get(dim_name) else {
        return Err(format!(
            "unknown or non-composite dimensionType '{dim_name}' on group '{group_name}'"
        ));
    };
    let find_int_field = |fname: &str| -> Result<(usize, PrimitiveKind), String> {
        let f = comp
            .fields
            .iter()
            .find(|f| f.name == fname)
            .ok_or_else(|| {
                format!(
                    "dimensionType '{dim_name}' on group '{group_name}' missing '{fname}' field"
                )
            })?;
        match &f.kind {
            TypeRef::Primitive(p)
                if p.primitive.is_unsigned_integer()
                    && p.length == 1
                    && p.presence != Presence::Constant =>
            {
                Ok((f.offset, p.primitive))
            }
            _ => Err(format!(
                "dimensionType '{dim_name}' field '{fname}' on group '{group_name}' must be scalar non-constant unsigned integer"
            )),
        }
    };
    let (blk_off, blk_kind) = find_int_field("blockLength")?;
    let (num_off, num_kind) = find_int_field("numInGroup")?;
    let Some(blk_end) = blk_off.checked_add(blk_kind.byte_len()) else {
        return Err(format!("dimensionType '{dim_name}' overflow"));
    };
    let Some(num_end) = num_off.checked_add(num_kind.byte_len()) else {
        return Err(format!("dimensionType '{dim_name}' overflow"));
    };
    if comp.byte_len == 0
        || comp.byte_len > u16::MAX as usize
        || blk_end > comp.byte_len
        || num_end > comp.byte_len
        || (blk_off < num_end && num_off < blk_end)
    {
        return Err(format!(
            "malformed dimensionType '{dim_name}' bounds or overlap on group '{group_name}'"
        ));
    }
    Ok((comp.byte_len, blk_off, blk_kind, num_off, num_kind))
}

fn parse_header_layout(
    header_name: &str,
    byte_order: ByteOrder,
    types: &BTreeMap<String, TypeRef>,
) -> Result<MessageHeaderLayout, String> {
    let Some(TypeRef::Composite(comp)) = types.get(header_name) else {
        return Err(format!(
            "unknown or non-composite headerType '{header_name}' on messageSchema"
        ));
    };
    if comp.byte_len == 0 || comp.byte_len > u16::MAX as usize {
        return Err(format!(
            "headerType '{header_name}' byte_len {} out of range (1..={})",
            comp.byte_len,
            u16::MAX
        ));
    }
    let find_int_field = |fname: &str| -> Result<HeaderFieldLayout, String> {
        let f = comp
            .fields
            .iter()
            .find(|f| f.name == fname)
            .ok_or_else(|| format!("headerType '{header_name}' missing '{fname}' field"))?;
        match &f.kind {
            TypeRef::Primitive(p)
                if f.presence != Presence::Constant
                    && p.presence != Presence::Constant
                    && p.primitive.is_unsigned_integer()
                    && p.length == 1 =>
            {
                let end = f
                    .offset
                    .checked_add(p.primitive.byte_len())
                    .ok_or_else(|| format!("headerType '{header_name}.{fname}' offset overflow"))?;
                if end > comp.byte_len {
                    return Err(format!(
                        "headerType '{header_name}.{fname}' exceeds composite byte_len {}",
                        comp.byte_len
                    ));
                }
                Ok(HeaderFieldLayout {
                    offset: f.offset,
                    kind: p.primitive,
                })
            }
            _ => Err(format!(
                "headerType '{header_name}' field '{fname}' must be scalar non-constant unsigned integer"
            )),
        }
    };
    let block_length = find_int_field("blockLength")?;
    let template_id = find_int_field("templateId")?;
    let schema_id = find_int_field("schemaId")?;
    let version = find_int_field("version")?;
    let intervals = [
        ("blockLength", block_length.offset, block_length.offset + block_length.kind.byte_len()),
        ("templateId", template_id.offset, template_id.offset + template_id.kind.byte_len()),
        ("schemaId", schema_id.offset, schema_id.offset + schema_id.kind.byte_len()),
        ("version", version.offset, version.offset + version.kind.byte_len()),
    ];
    for i in 0..intervals.len() {
        for j in (i + 1)..intervals.len() {
            let (n1, s1, e1) = intervals[i];
            let (n2, s2, e2) = intervals[j];
            if s1 < e2 && s2 < e1 {
                return Err(format!(
                    "headerType '{header_name}' fields '{n1}' and '{n2}' overlap"
                ));
            }
        }
    }
    Ok(MessageHeaderLayout {
        name: header_name.to_string(),
        byte_len: comp.byte_len,
        byte_order,
        block_length,
        template_id,
        schema_id,
        version,
    })
}

fn resolve_encoding_primitive(
    enc: &str,
    types: &BTreeMap<String, TypeRef>,
) -> Result<PrimitiveKind, String> {
    if let Some(p) = PrimitiveKind::from_sbe_name(enc) {
        return Ok(p);
    }
    if let Some(TypeRef::Primitive(p)) = types.get(enc) {
        if p.length != 1 || p.presence == Presence::Constant {
            return Err(format!(
                "encodingType '{enc}' must be a non-constant scalar primitive type"
            ));
        }
        return Ok(p.primitive);
    }
    Err(format!("unknown encodingType '{enc}'"))
}

fn parse_presence(raw: Option<&str>, ctx: &str) -> Result<Presence, String> {
    match raw {
        None | Some("required") => Ok(Presence::Required),
        Some("optional") => Ok(Presence::Optional),
        Some("constant") => Ok(Presence::Constant),
        Some(other) => Err(format!("unknown presence '{other}' on {ctx}")),
    }
}

fn builtin_primitives() -> BTreeMap<String, TypeRef> {
    let mut map = BTreeMap::new();
    for name in [
        "char", "int8", "uint8", "int16", "uint16", "int32", "uint32", "int64", "uint64", "float",
        "double",
    ] {
        let p = PrimitiveKind::from_sbe_name(name).unwrap();
        map.insert(
            name.to_string(),
            TypeRef::Primitive(Arc::new(PrimitiveTypeDef {
                name: name.to_string(),
                primitive: p,
                length: 1,
                presence: Presence::Required,
                const_value: None,
                character_encoding: if p == PrimitiveKind::Char {
                    Some("US-ASCII".to_string())
                } else {
                    None
                },
                min_value: None,
                max_value: None,
                null_value: None,
            })),
        );
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(xml: &str) -> BTreeMap<String, MessageSchema> {
        let mut out = BTreeMap::new();
        parse_schema_xml(xml, &mut out).unwrap_or_else(|e| panic!("unexpected XML error: {e}"));
        out
    }

    fn parse_err(xml: &str) -> String {
        let mut out = BTreeMap::new();
        parse_schema_xml(xml, &mut out).expect_err("expected XML validation error")
    }

    #[test]
    fn rejects_invalid_xml_constructs() {
        let invalid_cases = [
            (
                "unknown byteOrder",
                "byteOrder",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1" byteOrder="middleEndian"><sbe:message name="M" id="1"/></sbe:messageSchema>"#,
            ),
            (
                "unknown presence",
                "presence",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="T" primitiveType="uint8" presence="nullable"/></types></sbe:messageSchema>"#,
            ),
            (
                "missing primitiveType",
                "primitiveType",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="T"/></types></sbe:messageSchema>"#,
            ),
            (
                "missing enum encodingType",
                "encodingType",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="E"><validValue name="A">1</validValue></enum></types></sbe:messageSchema>"#,
            ),
            (
                "missing set encodingType",
                "encodingType",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><set name="S"><choice name="A">0</choice></set></types></sbe:messageSchema>"#,
            ),
            (
                "malformed offset",
                "offset",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><field name="x" id="1" type="uint8" offset="abc"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "malformed sinceVersion",
                "sinceVersion",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><field name="x" id="1" type="uint8" sinceVersion="bad"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "malformed minValue",
                "minValue",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="T" primitiveType="uint8" minValue="nope"/></types></sbe:messageSchema>"#,
            ),
            (
                "malformed blockLength",
                "blockLength",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1" blockLength="bad"/></sbe:messageSchema>"#,
            ),
            (
                "explicit blockLength smaller than computed",
                "smaller than computed",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1" blockLength="4"><field name="x" id="1" type="uint64"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "blockLength exceeds u16::MAX",
                "exceeds u16::MAX",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1" blockLength="65536"/></sbe:messageSchema>"#,
            ),
            (
                "missing data type attribute",
                "missing 'type'",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><data name="d" id="1"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "unknown data type heuristic disabled",
                "unknown or non-composite varData",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><data name="d" id="1" type="varAsciiEncoding"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "varData missing length field",
                "missing 'length'",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badVar"><type name="varData" primitiveType="uint8" length="0"/></composite></types><sbe:message name="M" id="1"><data name="d" id="1" type="badVar"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "varData signed length field",
                "invalid 'length' layout",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badVar"><type name="length" primitiveType="int32"/><type name="varData" primitiveType="uint8" length="0"/></composite></types><sbe:message name="M" id="1"><data name="d" id="1" type="badVar"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "varData length at nonzero offset",
                "invalid 'length' layout",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badVar"><type name="length" primitiveType="uint16" offset="2"/><type name="varData" primitiveType="uint8" length="0" offset="4"/></composite></types><sbe:message name="M" id="1"><data name="d" id="1" type="badVar"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "varData missing varData child",
                "missing 'varData'",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badVar"><type name="length" primitiveType="uint16"/></composite></types><sbe:message name="M" id="1"><data name="d" id="1" type="badVar"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "varData padded before varData",
                "invalid 'varData' layout",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badVar"><type name="length" primitiveType="uint16"/><type name="varData" primitiveType="uint8" length="0" offset="4"/></composite></types><sbe:message name="M" id="1"><data name="d" id="1" type="badVar"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "missing dimensionType",
                "unknown or non-composite dimensionType",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><group name="g" id="1" dimensionType="missingDim"><field name="x" id="2" type="uint8"/></group></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "signed dimensionType numInGroup",
                "scalar non-constant unsigned integer",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badDim"><type name="blockLength" primitiveType="uint16"/><type name="numInGroup" primitiveType="int16"/></composite></types><sbe:message name="M" id="1"><group name="g" id="1" dimensionType="badDim"><field name="x" id="2" type="uint8"/></group></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "overlapping dimensionType offsets",
                "bounds or overlap",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badDim"><type name="blockLength" primitiveType="uint16" offset="0"/><type name="numInGroup" primitiveType="uint16" offset="0"/></composite></types><sbe:message name="M" id="1"><group name="g" id="1" dimensionType="badDim"><field name="x" id="2" type="uint8"/></group></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "array dimensionType field",
                "scalar non-constant unsigned integer",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badDim"><type name="blockLength" primitiveType="uint16" length="2"/><type name="numInGroup" primitiveType="uint16"/></composite></types><sbe:message name="M" id="1"><group name="g" id="1" dimensionType="badDim"><field name="x" id="2" type="uint8"/></group></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "constant dimensionType field",
                "scalar non-constant unsigned integer",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="badDim"><type name="blockLength" primitiveType="uint16" presence="constant">4</type><type name="numInGroup" primitiveType="uint16"/></composite></types><sbe:message name="M" id="1"><group name="g" id="1" dimensionType="badDim"><field name="x" id="2" type="uint8"/></group></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "group blockLength overflows uint8 dimension",
                "overflows dimension blockLength",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="smallDim"><type name="blockLength" primitiveType="uint8"/><type name="numInGroup" primitiveType="uint8"/></composite></types><sbe:message name="M" id="1"><group name="g" id="1" dimensionType="smallDim" blockLength="300"><field name="x" id="2" type="uint8"/></group></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "message field using length zero primitive",
                "zero-length primitive type",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="Z" primitiveType="uint8" length="0"/></types><sbe:message name="M" id="1"><field name="z" id="1" type="Z"/></sbe:message></sbe:messageSchema>"#,
            ),
            (
                "non-integer enum encodingType",
                "non-integer encodingType",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="E" encodingType="float"><validValue name="A">1</validValue></enum></types></sbe:messageSchema>"#,
            ),
            (
                "non-integer set encodingType",
                "non-integer encodingType",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><set name="S" encodingType="double"><choice name="A">0</choice></set></types></sbe:messageSchema>"#,
            ),
            (
                "set bit_index out of bounds",
                "out of bounds",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><set name="S" encodingType="uint8"><choice name="A">8</choice></set></types></sbe:messageSchema>"#,
            ),
            (
                "missing validValue text",
                "missing validValue text",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="E" encodingType="uint8"><validValue name="A"></validValue></enum></types></sbe:messageSchema>"#,
            ),
            (
                "missing choice text",
                "missing bit index",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><set name="S" encodingType="uint8"><choice name="A"/></set></types></sbe:messageSchema>"#,
            ),
            (
                "out of range minValue",
                "out of range",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="T" primitiveType="uint8" minValue="256"/></types></sbe:messageSchema>"#,
            ),
            (
                "out of range enum value",
                "out of range",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="E" encodingType="int8"><validValue name="A">128</validValue></enum></types></sbe:messageSchema>"#,
            ),
            (
                "out of range constant value",
                "out of range",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="T" primitiveType="uint8" presence="constant">256</type></types></sbe:messageSchema>"#,
            ),
            (
                "non-finite NaN float constant",
                "non-finite float",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="F" primitiveType="float" presence="constant">NaN</type></types></sbe:messageSchema>"#,
            ),
            (
                "non-finite inf double constant",
                "non-finite double",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="D" primitiveType="double" presence="constant">inf</type></types></sbe:messageSchema>"#,
            ),
            (
                "f32 overflowing constant",
                "non-finite float",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="F" primitiveType="float" presence="constant">1e300</type></types></sbe:messageSchema>"#,
            ),
            (
                "multi-char enum validValue",
                "invalid char enum value",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="E" encodingType="char"><validValue name="A">AB</validValue></enum></types></sbe:messageSchema>"#,
            ),
            (
                "empty char enum validValue",
                "missing validValue text",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="E" encodingType="char"><validValue name="A"></validValue></enum></types></sbe:messageSchema>"#,
            ),
            (
                "whitespace char enum validValue",
                "invalid char enum value",
                "<sbe:messageSchema xmlns:sbe=\"http://fixprotocol.io/2016/sbe\" package=\"p\" id=\"1\"><types><enum name=\"E\" encodingType=\"char\"><validValue name=\"A\">\n\t</validValue></enum></types></sbe:messageSchema>",
            ),
            (
                "constant field without constant value",
                "without a constant value",
                r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><field name="k" id="1" type="uint8" presence="constant"/></sbe:message></sbe:messageSchema>"#,
            ),
        ];
        for (label, substr, xml) in invalid_cases {
            let err = parse_err(xml);
            assert!(
                err.contains(substr),
                "{label} expected '{substr}', got: {err}"
            );
        }
    }

    #[test]
    fn accepts_valid_edge_cases_char_enums_length_zero_and_custom_dimension() {
        let xml = r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="7" version="2" byteOrder="littleEndian">
          <types>
            <composite name="customDim">
              <type name="numInGroup" primitiveType="uint8" offset="0"/>
              <type name="blockLength" primitiveType="uint32" offset="2"/>
            </composite>
            <composite name="varBytes">
              <type name="length" primitiveType="uint16"/>
              <type name="varData" primitiveType="uint8" length="0" characterEncoding="null"/>
            </composite>
            <enum name="CharCode" encodingType="char" nullValue="0">
              <validValue name="ONE">1</validValue>
              <validValue name="SPACE"> </validValue>
            </enum>
          </types>
          <sbe:message name="Sample" id="1">
            <field name="c" id="1" type="CharCode"/>
            <group name="items" id="2" dimensionType="customDim" sinceVersion="2">
              <field name="v" id="3" type="uint32"/>
            </group>
            <data name="payload" id="4" type="varBytes"/>
          </sbe:message>
        </sbe:messageSchema>"#;

        let msgs = parse_ok(xml);
        let msg = &msgs["p.Sample"];
        match &msg.fields[0].ty {
            TypeRef::Enum(edef) => {
                assert_eq!(edef.null_value, Some(0));
                assert_eq!(edef.cases[0].value, b'1' as i128);
                assert_eq!(edef.cases[1].value, b' ' as i128);
            }
            other => panic!("expected enum, got {other:?}"),
        }
        let g = &msg.groups[0];
        assert_eq!(g.dim_byte_len, 6);
        assert_eq!(g.num_in_group_offset, 0);
        assert_eq!(g.num_in_group_kind, PrimitiveKind::Uint8);
        assert_eq!(g.block_len_offset, 2);
        assert_eq!(g.block_len_kind, PrimitiveKind::Uint32);
        assert_eq!(g.block_length, 4);
        assert_eq!(msg.data_fields[0].length_type, PrimitiveKind::Uint16);

        let default_dim_xml = r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="8" version="1">
          <types>
            <composite name="groupSizeEncoding">
              <type name="blockLength" primitiveType="uint16"/>
              <type name="numInGroup" primitiveType="uint32" offset="4"/>
            </composite>
          </types>
          <sbe:message name="M" id="1">
            <group name="items" id="1">
              <field name="v" id="2" type="uint16"/>
            </group>
          </sbe:message>
        </sbe:messageSchema>"#;
        let default_msgs = parse_ok(default_dim_xml);
        let dg = &default_msgs["p.M"].groups[0];
        assert_eq!(dg.dim_byte_len, 8);
        assert_eq!(dg.num_in_group_offset, 4);
        assert_eq!(dg.num_in_group_kind, PrimitiveKind::Uint32);
    }

    #[test]
    fn sbe_01_dag_shares_arc_composites_and_bounds_depth_and_paths() {
        use std::collections::HashSet;

        fn count_unique_composites(ty: &TypeRef, seen: &mut HashSet<usize>) {
            if let TypeRef::Composite(c) = ty {
                seen.insert(Arc::as_ptr(c) as usize);
                for f in &c.fields {
                    count_unique_composites(&f.kind, seen);
                }
            }
        }

        // 1. 16-level <composite><ref> DAG succeeds with 17 unique Arc<CompositeDef> allocations.
        let mut dag_xml = String::from(
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="9" version="0"><types>
            <composite name="n0"><type name="v" primitiveType="uint64"/></composite>"#,
        );
        for i in 1..=16 {
            dag_xml.push_str(&format!(
                r#"<composite name="n{i}"><ref name="a" type="n{}" offset="0"/><ref name="b" type="n{}" offset="0"/></composite>"#,
                i - 1,
                i - 1
            ));
        }
        dag_xml.push_str(
            r#"</types><sbe:message name="DagMsg" id="1"><field name="root" id="1" type="n16"/></sbe:message></sbe:messageSchema>"#,
        );
        let dag_msgs = parse_ok(&dag_xml);
        let mut ptrs = HashSet::new();
        count_unique_composites(&dag_msgs["p.DagMsg"].fields[0].ty, &mut ptrs);
        assert_eq!(ptrs.len(), 17);

        // 2. Depth > 32 for <group>, inline <composite>, and transitive <ref> chain returns Err.
        let mut group_xml = String::from(
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="10" version="0">
            <types><composite name="groupSizeEncoding"><type name="blockLength" primitiveType="uint16"/><type name="numInGroup" primitiveType="uint16"/></composite></types>
            <sbe:message name="DeepG" id="1">"#,
        );
        for i in 0..34 {
            group_xml.push_str(&format!(r#"<group name="g{i}" id="{}">"#, i + 1));
        }
        group_xml.push_str(r#"<field name="leaf" id="99" type="uint8"/>"#);
        for _ in 0..34 {
            group_xml.push_str("</group>");
        }
        group_xml.push_str("</sbe:message></sbe:messageSchema>");
        let mut out = BTreeMap::new();
        assert!(parse_schema_xml(&group_xml, &mut out).is_err());

        let mut inline_comp_xml = String::from(
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="11" version="0"><types>"#,
        );
        for i in 0..34 {
            inline_comp_xml.push_str(&format!(r#"<composite name="c{i}">"#));
        }
        inline_comp_xml.push_str(r#"<type name="leaf" primitiveType="uint8"/>"#);
        for _ in 0..34 {
            inline_comp_xml.push_str("</composite>");
        }
        inline_comp_xml.push_str(
            r#"</types><sbe:message name="DeepC" id="1"><field name="x" id="1" type="c0"/></sbe:message></sbe:messageSchema>"#,
        );
        assert!(parse_schema_xml(&inline_comp_xml, &mut out).is_err());

        let mut ref_chain_xml = String::from(
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="12" version="0"><types>
            <composite name="r0"><type name="v" primitiveType="uint8"/></composite>"#,
        );
        for i in 1..=33 {
            ref_chain_xml.push_str(&format!(
                r#"<composite name="r{i}"><ref name="next" type="r{}"/></composite>"#,
                i - 1
            ));
        }
        ref_chain_xml.push_str(
            r#"</types><sbe:message name="DeepRef" id="1"><field name="x" id="1" type="r33"/></sbe:message></sbe:messageSchema>"#,
        );
        assert!(parse_schema_xml(&ref_chain_xml, &mut out).is_err());

        // 3. Manifest traversal and symlink escapes are rejected.
        let tmp = std::env::temp_dir().join(format!("sbe-manifest-sec-{}", std::process::id()));
        let res_dir = tmp.join("resources");
        let outside_dir = tmp.join("outside");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&res_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("escape.xml"), &dag_xml).unwrap();
        std::fs::write(outside_dir.join("escape.txt"), "escape.xml\n").unwrap();
        assert!(SchemaRegistry::load_from_manifest(&tmp, "resources", "../outside/escape.txt").is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside_dir.join("escape.xml"),
                res_dir.join("symlink.xml"),
            )
            .unwrap();
            std::fs::write(res_dir.join("manifest.txt"), "symlink.xml\n").unwrap();
            assert!(SchemaRegistry::load_from_manifest(&tmp, "resources", "manifest.txt").is_err());
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn schema_valueref_const_array_headertype_order_duplicates_and_manifests() {
        // 1. valueRef constant enum + constant char[6] + custom 10B headerType
        let xml = r#"
        <sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="w5" id="77" version="1" headerType="extHeader" byteOrder="bigEndian">
          <types>
            <composite name="extHeader">
              <type name="blockLength" primitiveType="uint16" offset="0"/>
              <type name="templateId" primitiveType="uint32" offset="2"/>
              <type name="schemaId" primitiveType="uint16" offset="6"/>
              <type name="version" primitiveType="uint16" offset="8"/>
            </composite>
            <type name="ConstTag6" primitiveType="char" length="6" presence="constant">TAG</type>
            <enum name="Side" encodingType="uint8">
              <validValue name="BUY">1</validValue>
              <validValue name="SELL">2</validValue>
            </enum>
          </types>
          <sbe:message name="Order" id="9">
            <field name="side" id="1" type="Side" presence="constant" valueRef="Side.BUY"/>
            <field name="tag" id="2" type="ConstTag6"/>
            <field name="qty" id="3" type="uint64"/>
          </sbe:message>
        </sbe:messageSchema>"#;
        let msgs = parse_ok(xml);
        let msg = &msgs["w5.Order"];
        assert_eq!(msg.header_layout.byte_len, 10);
        assert_eq!(msg.header_layout.template_id.kind, PrimitiveKind::Uint32);
        assert_eq!(msg.block_length, 8);
        assert_eq!(msg.fields[0].const_enum_value, Some(1));
        assert_eq!(msg.fields[1].presence, Presence::Constant);
        match &msg.fields[1].ty {
            TypeRef::Primitive(p) => {
                assert_eq!(p.constant_padded_bytes().unwrap().unwrap(), b"TAG\0\0\0");
            }
            other => panic!("expected primitive, got {other:?}"),
        }

        // 2. Rejected edge cases: wrong valueRef, section order, duplicates, narrow min>max, custom array encoding, bad headerType
        let bad_cases = [
            ("valueRef wrong enum", "instead of 'Side'", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="Side" encodingType="uint8"><validValue name="BUY">1</validValue></enum></types><sbe:message name="M" id="1"><field name="s" id="1" type="Side" presence="constant" valueRef="Other.BUY"/></sbe:message></sbe:messageSchema>"#),
            ("valueRef missing attr", "missing 'valueRef'", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="Side" encodingType="uint8"><validValue name="BUY">1</validValue></enum></types><sbe:message name="M" id="1"><field name="s" id="1" type="Side" presence="constant"/></sbe:message></sbe:messageSchema>"#),
            ("constant non-char array", "constant non-char array", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="Arr" primitiveType="uint16" length="2" presence="constant">5</type></types><sbe:message name="M" id="1"><field name="a" id="1" type="Arr"/></sbe:message></sbe:messageSchema>"#),
            ("section order field after group", "must precede <group>", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><group name="g" id="1"><field name="x" id="2" type="uint8"/></group><field name="y" id="3" type="uint8"/></sbe:message></sbe:messageSchema>"#),
            ("section order group after data", "must precede <data>", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><composite name="vb"><type name="length" primitiveType="uint16"/><type name="varData" primitiveType="uint8" length="0"/></composite></types><sbe:message name="M" id="1"><data name="d" id="1" type="vb"/><group name="g" id="2"><field name="x" id="3" type="uint8"/></group></sbe:message></sbe:messageSchema>"#),
            ("duplicate field name", "duplicate member name", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><sbe:message name="M" id="1"><field name="x" id="1" type="uint8"/><field name="x" id="2" type="uint8"/></sbe:message></sbe:messageSchema>"#),
            ("duplicate validValue numeric", "duplicate numeric enum value", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><enum name="E" encodingType="uint8"><validValue name="A">1</validValue><validValue name="B">1</validValue></enum></types></sbe:messageSchema>"#),
            ("duplicate set bit", "duplicate bit index", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><set name="S" encodingType="uint8"><choice name="A">0</choice><choice name="B">0</choice></set></types></sbe:messageSchema>"#),
            ("effective min > max", "effective minValue", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="T" primitiveType="int8" maxValue="-128"/></types></sbe:messageSchema>"#),
            ("array encodingType", "non-constant scalar primitive", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="U2" primitiveType="uint8" length="2"/><enum name="E" encodingType="U2"><validValue name="A">1</validValue></enum></types></sbe:messageSchema>"#),
            ("overlapping headerType", "overlap", r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1" headerType="badHdr"><types><composite name="badHdr"><type name="blockLength" primitiveType="uint16" offset="0"/><type name="templateId" primitiveType="uint16" offset="1"/><type name="schemaId" primitiveType="uint16" offset="4"/><type name="version" primitiveType="uint16" offset="6"/></composite></types></sbe:messageSchema>"#),
        ];
        for (label, substr, bad_xml) in bad_cases {
            let err = parse_err(bad_xml);
            assert!(err.contains(substr), "{label}: expected '{substr}', got: {err}");
        }

        // 3. Multi-root load_from_manifests
        let tmp = std::env::temp_dir().join(format!("sbe-multiroot-{}", std::process::id()));
        let r1 = tmp.join("r1");
        let r2 = tmp.join("r2");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&r1).unwrap();
        std::fs::create_dir_all(&r2).unwrap();
        std::fs::write(r1.join("manifest.txt"), "s1.xml\n").unwrap();
        std::fs::write(
            r1.join("s1.xml"),
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p1" id="1"><sbe:message name="A" id="1"/></sbe:messageSchema>"#,
        ).unwrap();
        std::fs::write(r2.join("manifest.txt"), "s2.xml\n").unwrap();
        std::fs::write(
            r2.join("s2.xml"),
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p2" id="2"><sbe:message name="B" id="1"/></sbe:messageSchema>"#,
        ).unwrap();
        let reg = SchemaRegistry::load_from_manifests(
            &tmp,
            &["r1".into(), "r2".into()],
            "manifest.txt",
        )
        .unwrap();
        assert!(reg.messages.contains_key("p1.A") && reg.messages.contains_key("p2.B"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sbe_01_and_sbe_03_dag_u64max_const_resources_and_header_caps() {
        // SBE-01a: depth-32 binary <composite><ref> diamond must be rejected.
        let mut dag_xml = String::from(
            r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types>
  <composite name="n0"><type name="x" primitiveType="uint8"/></composite>
"#,
        );
        for i in 1..=32 {
            dag_xml.push_str(&format!(
                "  <composite name=\"n{i}\"><ref name=\"a\" type=\"n{p}\" offset=\"0\"/><ref name=\"b\" type=\"n{p}\" offset=\"0\"/></composite>\n",
                p = i - 1
            ));
        }
        dag_xml.push_str(
            r#"</types><sbe:message name="M" id="1"><field name="root" id="1" type="n32"/></sbe:message></sbe:messageSchema>"#,
        );
        let err_a = parse_err(&dag_xml);
        assert!(err_a.contains("budget") || err_a.contains("exceeds"), "err={err_a}");

        // SBE-01b: Constant char array with length=u64::MAX must return Err, never panic.
        let huge_const = r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="C" primitiveType="char" presence="constant" length="18446744073709551615">A</type></types></sbe:messageSchema>"#;
        let err_b = parse_err(huge_const);
        assert!(!err_b.is_empty());

        // SBE-01b (field-level presence="constant" override): huge length rejected without panic.
        let huge_override = r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1"><types><type name="OptHugeChar" primitiveType="char" presence="optional" length="100000">A</type></types><sbe:message name="M" id="1"><field name="f" id="1" type="OptHugeChar" presence="constant"/></sbe:message></sbe:messageSchema>"#;
        let err_override = parse_err(huge_override);
        assert!(err_override.contains("exceeds maximum"), "err={err_override}");

        // SBE-03: headerType > u16::MAX bytes rejected.
        let huge_hdr = r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="p" id="1" headerType="bigHdr"><types><composite name="bigHdr"><type name="blockLength" primitiveType="uint16" offset="0"/><type name="templateId" primitiveType="uint16" offset="2"/><type name="schemaId" primitiveType="uint16" offset="4"/><type name="version" primitiveType="uint16" offset="6"/><type name="pad" primitiveType="uint8" offset="65535"/></composite></types></sbe:messageSchema>"#;
        assert!(parse_err(huge_hdr).contains("out of range"));

        // SBE-01e: escaping resources_dir rejected.
        let tmp = std::env::temp_dir().join(format!("sbe-escape-{}", std::process::id()));
        let sub = tmp.join("pkg");
        let outside = tmp.join("outside");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("manifest.txt"), "").unwrap();
        let esc_err = SchemaRegistry::load_from_manifest(&sub, "../outside", "manifest.txt").unwrap_err();
        assert!(esc_err.contains("escapes manifest directory"), "err={esc_err}");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
