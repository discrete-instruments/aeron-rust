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
        let is_non_relative = |p: &Path| {
            p.is_absolute()
                || p.has_root()
                || p.components()
                    .any(|c| matches!(c, Component::RootDir | Component::Prefix(_)))
        };
        let manifest_path = if is_non_relative(Path::new(manifest_file)) {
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
            if is_non_relative(rel)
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
    let schema_id: u16 = parse_opt_attr::<u16>(root, "id", "messageSchema")?.unwrap_or(1);
    let version: u16 = parse_opt_attr::<u16>(root, "version", "messageSchema")?.unwrap_or(0);
    let byte_order = match root.attribute("byteOrder") {
        None | Some("littleEndian") => ByteOrder::LittleEndian,
        Some("bigEndian") => ByteOrder::BigEndian,
        Some(other) => return Err(format!("unknown byteOrder '{other}' on messageSchema")),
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
        let msg_ctx = format!("SBE message '{name}'");
        let id: u16 = node
            .attribute("id")
            .ok_or_else(|| format!("{msg_ctx} missing 'id'"))?
            .parse()
            .map_err(|_| format!("invalid id for {msg_ctx}"))?;
        let explicit_block_len = parse_opt_attr::<usize>(node, "blockLength", &msg_ctx)?;

        let (fields, groups, data_fields, computed_block_len) =
            parse_member_sequence(node, &types)?;
        let block_length = validate_block_length(explicit_block_len, computed_block_len, &msg_ctx)?;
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
                let ctx = format!("field '{name}'");
                let id: u16 = parse_opt_attr::<u16>(child, "id", &ctx)?.unwrap_or(0);
                let ty_name = child
                    .attribute("type")
                    .ok_or_else(|| format!("{ctx} missing 'type'"))?;
                let ty = types
                    .get(ty_name)
                    .ok_or_else(|| format!("unknown type '{ty_name}' on {ctx}"))?
                    .clone();
                if matches!(&ty, TypeRef::Primitive(p) if p.length == 0) {
                    return Err(format!(
                        "zero-length primitive type '{ty_name}' is not allowed on message {ctx}"
                    ));
                }
                let presence = parse_presence(child.attribute("presence"), &ctx)?;
                if presence == Presence::Constant
                    && matches!(&ty, TypeRef::Primitive(p) if p.const_value.is_none())
                {
                    return Err(format!(
                        "constant {ctx} references type '{ty_name}' without a constant value"
                    ));
                }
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
                    ty,
                });
            }
            "group" => {
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "group missing 'name'".to_string())?
                    .to_string();
                let ctx = format!("group '{name}'");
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
                let (gf, gg, gd, g_len) = parse_member_sequence(child, types)?;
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
                let name = child
                    .attribute("name")
                    .ok_or_else(|| "data field missing 'name'".to_string())?
                    .to_string();
                let ctx = format!("data field '{name}'");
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
    if presence == Presence::Constant {
        let cv = const_value
            .as_deref()
            .ok_or_else(|| format!("constant {ctx} missing value"))?;
        match primitive {
            PrimitiveKind::Char => {
                if length <= 1 && cv.len() != 1 {
                    return Err(format!("invalid char constant '{cv}' in {ctx}"));
                } else if length > 1 && cv.len() > length {
                    return Err(format!(
                        "char constant '{cv}' exceeds length {length} in {ctx}"
                    ));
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
    }
    let character_encoding = node.attribute("characterEncoding").map(|s| s.to_string());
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
    if let (Some(mn), Some(mx)) = (min_value, max_value) {
        if mn > mx {
            return Err(format!("minValue ({mn}) > maxValue ({mx}) on {ctx}"));
        }
    }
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
    for vv in node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "validValue")
    {
        let cname = vv
            .attribute("name")
            .ok_or_else(|| format!("validValue in {ctx} missing 'name'"))?
            .to_string();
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
    for ch in node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "choice")
    {
        let cname = ch
            .attribute("name")
            .ok_or_else(|| format!("choice in set '{name}' missing 'name'"))?
            .to_string();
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
        let ctx = format!("composite field '{name}.{fname}'");
        let offset = parse_opt_attr::<usize>(child, "offset", &ctx)?.unwrap_or(cursor);
        let len = kind.byte_len();
        cursor = offset
            .checked_add(len)
            .ok_or_else(|| format!("offset overflow on {ctx}"))?;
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
}
