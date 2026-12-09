use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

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
    pub kind: TypeRef,
}

#[derive(Debug, Clone)]
pub struct CompositeDef {
    pub name: String,
    pub byte_len: usize,
    pub fields: Vec<CompositeField>,
}

#[derive(Debug, Clone)]
pub enum TypeRef {
    Primitive(PrimitiveTypeDef),
    Enum(EnumDef),
    Set(SetDef),
    Composite(CompositeDef),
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
}

#[derive(Debug, Clone)]
pub struct MessageField {
    pub name: String,
    pub id: u16,
    pub offset: usize,
    pub since_version: u16,
    pub presence: Presence,
    pub ty: TypeRef,
}

#[derive(Debug, Clone)]
pub struct GroupField {
    pub name: String,
    pub id: u16,
    pub since_version: u16,
    pub block_length: usize,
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
        self.character_encoding
            .as_deref()
            .is_some_and(|c| !c.eq_ignore_ascii_case("null") && !c.is_empty())
    }
}

#[derive(Debug, Clone)]
pub struct MessageSchema {
    pub fqn: String,
    pub name: String,
    pub id: u16,
    pub schema_id: u16,
    pub version: u16,
    pub block_length: usize,
    pub byte_order: ByteOrder,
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
        let res_root = if Path::new(resources_dir).is_absolute() {
            PathBuf::from(resources_dir)
        } else {
            manifest_dir.join(resources_dir)
        };
        let manifest_path = if Path::new(manifest_file).is_absolute() {
            return Err(format!(
                "manifest path '{manifest_file}' must be relative to '{resources_dir}'"
            ));
        } else {
            res_root.join(manifest_file)
        };
        let manifest_text = std::fs::read_to_string(&manifest_path).map_err(|e| {
            format!(
                "failed to read SBE schema manifest {}: {e}",
                manifest_path.display()
            )
        })?;

        let mut watched_files = vec![manifest_path];
        let mut messages = BTreeMap::new();

        for (line_no, raw_line) in manifest_text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let rel = Path::new(trimmed);
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(format!(
                    "manifest line {} ('{trimmed}') must be relative to '{resources_dir}' without '..'",
                    line_no + 1
                ));
            }
            let xml_path = res_root.join(rel);
            let xml_text = std::fs::read_to_string(&xml_path).map_err(|e| {
                format!(
                    "failed to read SBE schema '{}': {e}",
                    xml_path.display()
                )
            })?;
            parse_schema_xml(&xml_text, &mut messages)?;
            watched_files.push(xml_path);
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
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| format!("failed to parse SBE XML schema: {e}"))?;
    let root = doc.root_element();
    let package = root.attribute("package").unwrap_or("default").trim();
    let schema_id: u16 = root
        .attribute("id")
        .unwrap_or("1")
        .parse()
        .map_err(|_| "invalid messageSchema id".to_string())?;
    let version: u16 = root
        .attribute("version")
        .unwrap_or("0")
        .parse()
        .map_err(|_| "invalid messageSchema version".to_string())?;
    let byte_order = match root.attribute("byteOrder").unwrap_or("littleEndian") {
        "bigEndian" => ByteOrder::BigEndian,
        _ => ByteOrder::LittleEndian,
    };

    let mut types: BTreeMap<String, TypeRef> = builtin_primitives();
    for child in root.children().filter(|n| n.is_element() && n.tag_name().name() == "types") {
        parse_types_block(child, &mut types)?;
    }

    for node in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "message")
    {
        let name = node
            .attribute("name")
            .ok_or_else(|| "SBE message missing 'name'".to_string())?
            .to_string();
        let id: u16 = node
            .attribute("id")
            .ok_or_else(|| format!("SBE message '{name}' missing 'id'"))?
            .parse()
            .map_err(|_| format!("invalid id for SBE message '{name}'"))?;
        let explicit_block_len = node
            .attribute("blockLength")
            .and_then(|v| v.parse::<usize>().ok());

        let (fields, groups, data_fields, computed_block_len) =
            parse_member_sequence(node, &types)?;
        let block_length = explicit_block_len.unwrap_or(computed_block_len);
        let fqn = format!("{package}.{name}");
        if out_messages.contains_key(&fqn) {
            return Err(format!("duplicate SBE message definition '{fqn}'"));
        }
        out_messages.insert(
            fqn.clone(),
            MessageSchema {
                fqn,
                name,
                id,
                schema_id,
                version,
                block_length,
                byte_order,
                fields,
                groups,
                data_fields,
            },
        );
    }

    Ok(())
}

type ParsedMemberSequence = (Vec<MessageField>, Vec<GroupField>, Vec<DataField>, usize);

fn parse_member_sequence(
    parent: roxmltree::Node,
    types: &BTreeMap<String, TypeRef>,
) -> Result<ParsedMemberSequence, String> {
    let mut fields = Vec::new();
    let mut groups = Vec::new();
    let mut data_fields = Vec::new();
    let mut cursor = 0usize;
    let mut max_end = 0usize;

    for child in parent.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "field" => {
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "field missing 'name'".to_string())?
                    .to_string();
                let id: u16 = child
                    .attribute("id")
                    .unwrap_or("0")
                    .parse()
                    .map_err(|_| format!("invalid field id for '{name}'"))?;
                let ty_name = child
                    .attribute("type")
                    .ok_or_else(|| format!("field '{name}' missing 'type'"))?;
                let ty = types
                    .get(ty_name)
                    .ok_or_else(|| format!("unknown type '{ty_name}' on field '{name}'"))?
                    .clone();
                let presence = parse_presence(child.attribute("presence"));
                let since_version: u16 = child
                    .attribute("sinceVersion")
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
                let offset = child
                    .attribute("offset")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(cursor);
                let size = if presence == Presence::Constant {
                    0
                } else {
                    ty.byte_len()
                };
                cursor = offset + size;
                max_end = max_end.max(cursor);
                fields.push(MessageField {
                    name,
                    id,
                    offset,
                    since_version,
                    presence,
                    ty,
                });
            }
            "group" => {
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "group missing 'name'".to_string())?
                    .to_string();
                let id: u16 = child
                    .attribute("id")
                    .unwrap_or("0")
                    .parse()
                    .map_err(|_| format!("invalid group id for '{name}'"))?;
                let since_version: u16 = child
                    .attribute("sinceVersion")
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
                let (gf, gg, gd, g_len) = parse_member_sequence(child, types)?;
                let block_length = child
                    .attribute("blockLength")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(g_len);
                groups.push(GroupField {
                    name,
                    id,
                    since_version,
                    block_length,
                    fields: gf,
                    groups: gg,
                    data_fields: gd,
                });
            }
            "data" => {
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "data field missing 'name'".to_string())?
                    .to_string();
                let id: u16 = child
                    .attribute("id")
                    .unwrap_or("0")
                    .parse()
                    .map_err(|_| format!("invalid data id for '{name}'"))?;
                let since_version: u16 = child
                    .attribute("sinceVersion")
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
                let ty_name = child.attribute("type").unwrap_or("varStringEncoding");
                let (length_type, composite_charset) = resolve_var_data_type(ty_name, types);
                let character_encoding = child
                    .attribute("characterEncoding")
                    .map(|s| s.to_string())
                    .or(composite_charset);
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

fn resolve_var_data_type(
    ty_name: &str,
    types: &BTreeMap<String, TypeRef>,
) -> (PrimitiveKind, Option<String>) {
    if let Some(TypeRef::Composite(comp)) = types.get(ty_name) {
        let len_kind = comp
            .fields
            .iter()
            .find(|f| f.name == "length")
            .and_then(|f| match &f.kind {
                TypeRef::Primitive(p) => Some(p.primitive),
                _ => None,
            })
            .unwrap_or(PrimitiveKind::Uint32);
        let charset = comp
            .fields
            .iter()
            .find(|f| f.name == "varData")
            .and_then(|f| match &f.kind {
                TypeRef::Primitive(p) => p.character_encoding.clone(),
                _ => None,
            });
        (len_kind, charset)
    } else if ty_name.contains("Ascii") {
        (PrimitiveKind::Uint16, Some("US-ASCII".to_string()))
    } else if ty_name.contains("String") {
        (PrimitiveKind::Uint32, Some("UTF-8".to_string()))
    } else {
        (PrimitiveKind::Uint32, None)
    }
}

fn parse_types_block(
    block: roxmltree::Node,
    types: &mut BTreeMap<String, TypeRef>,
) -> Result<(), String> {
    for node in block.children().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "type" => {
                let p = parse_primitive_node(node)?;
                types.insert(p.name.clone(), TypeRef::Primitive(p));
            }
            "enum" => {
                let e = parse_enum_node(node, types)?;
                types.insert(e.name.clone(), TypeRef::Enum(e));
            }
            "set" => {
                let s = parse_set_node(node, types)?;
                types.insert(s.name.clone(), TypeRef::Set(s));
            }
            "composite" => {
                let c = parse_composite_node(node, types)?;
                types.insert(c.name.clone(), TypeRef::Composite(c));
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
    let prim_str = node.attribute("primitiveType").unwrap_or("uint8");
    let primitive = PrimitiveKind::from_sbe_name(prim_str)
        .ok_or_else(|| format!("unknown primitiveType '{prim_str}' in '{name}'"))?;
    let length = node
        .attribute("length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1);
    let presence = parse_presence(node.attribute("presence"));
    let const_value = node.text().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    let character_encoding = node.attribute("characterEncoding").map(|s| s.to_string());
    let min_value = node
        .attribute("minValue")
        .and_then(|v| v.parse::<i128>().ok());
    let max_value = node
        .attribute("maxValue")
        .and_then(|v| v.parse::<i128>().ok());
    let null_value = node
        .attribute("nullValue")
        .and_then(|v| v.parse::<i128>().ok());
    Ok(PrimitiveTypeDef {
        name,
        primitive,
        length,
        presence,
        const_value,
        character_encoding,
        min_value,
        max_value,
        null_value,
    })
}

fn parse_enum_node(
    node: roxmltree::Node,
    types: &BTreeMap<String, TypeRef>,
) -> Result<EnumDef, String> {
    let name = node
        .attribute("name")
        .ok_or_else(|| "<enum> missing 'name'".to_string())?
        .to_string();
    let enc_str = node.attribute("encodingType").unwrap_or("uint8");
    let encoding = resolve_encoding_primitive(enc_str, types)?;
    let null_value = node
        .attribute("nullValue")
        .and_then(|v| v.parse::<i128>().ok())
        .or_else(|| encoding.default_range_and_null().2);
    let mut cases = Vec::new();
    for vv in node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "validValue")
    {
        let cname = vv
            .attribute("name")
            .ok_or_else(|| format!("validValue in enum '{name}' missing 'name'"))?
            .to_string();
        let raw_txt = vv.text().unwrap_or("0").trim();
        let value = if encoding == PrimitiveKind::Char && raw_txt.len() == 1 && !raw_txt.chars().all(|c| c.is_ascii_digit()) {
            raw_txt.as_bytes()[0] as i128
        } else {
            raw_txt
                .parse::<i128>()
                .map_err(|_| format!("invalid enum value '{raw_txt}' in '{name}.{cname}'"))?
        };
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
    let enc_str = node.attribute("encodingType").unwrap_or("uint8");
    let encoding = resolve_encoding_primitive(enc_str, types)?;
    let mut choices = Vec::new();
    for ch in node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "choice")
    {
        let cname = ch
            .attribute("name")
            .ok_or_else(|| format!("choice in set '{name}' missing 'name'"))?
            .to_string();
        let bit_index: u32 = ch
            .text()
            .unwrap_or("0")
            .trim()
            .parse()
            .map_err(|_| format!("invalid bit index in set '{name}.{cname}'"))?;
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
    node: roxmltree::Node,
    types: &BTreeMap<String, TypeRef>,
) -> Result<CompositeDef, String> {
    let name = node
        .attribute("name")
        .ok_or_else(|| "<composite> missing 'name'".to_string())?
        .to_string();
    let mut fields = Vec::new();
    let mut cursor = 0usize;
    let mut max_end = 0usize;
    for child in node.children().filter(|n| n.is_element()) {
        let (fname, kind) = match child.tag_name().name() {
            "type" => {
                let p = parse_primitive_node(child)?;
                (p.name.clone(), TypeRef::Primitive(p))
            }
            "enum" => {
                let e = parse_enum_node(child, types)?;
                (e.name.clone(), TypeRef::Enum(e))
            }
            "set" => {
                let s = parse_set_node(child, types)?;
                (s.name.clone(), TypeRef::Set(s))
            }
            "composite" => {
                let c = parse_composite_node(child, types)?;
                (c.name.clone(), TypeRef::Composite(c))
            }
            "ref" => {
                let rname = child
                    .attribute("name")
                    .ok_or_else(|| format!("<ref> in composite '{name}' missing 'name'"))?
                    .to_string();
                let rtype = child
                    .attribute("type")
                    .ok_or_else(|| format!("<ref> in composite '{name}' missing 'type'"))?;
                let target = types
                    .get(rtype)
                    .ok_or_else(|| format!("unknown ref type '{rtype}' in composite '{name}'"))?
                    .clone();
                (rname, target)
            }
            _ => continue,
        };
        let offset = child
            .attribute("offset")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(cursor);
        let len = kind.byte_len();
        cursor = offset + len;
        max_end = max_end.max(cursor);
        fields.push(CompositeField {
            name: fname,
            offset,
            kind,
        });
    }
    Ok(CompositeDef {
        name,
        byte_len: max_end,
        fields,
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
        return Ok(p.primitive);
    }
    Err(format!("unknown encodingType '{enc}'"))
}

fn parse_presence(raw: Option<&str>) -> Presence {
    match raw {
        Some("optional") => Presence::Optional,
        Some("constant") => Presence::Constant,
        _ => Presence::Required,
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
            TypeRef::Primitive(PrimitiveTypeDef {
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
            }),
        );
    }
    map
}
