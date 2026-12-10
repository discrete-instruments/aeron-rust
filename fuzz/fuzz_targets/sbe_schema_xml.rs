#![cfg_attr(feature = "libfuzzer", no_main)]

use std::collections::BTreeMap;

use sbe_domain_mapper_core::schema::parse_schema_xml;

fn fuzz_one(data: &[u8]) {
    let lossy;
    let xml = match std::str::from_utf8(data) {
        Ok(s) => s,
        Err(_) => {
            lossy = String::from_utf8_lossy(data);
            &lossy
        }
    };
    let mut msgs = BTreeMap::new();
    let _ = parse_schema_xml(xml, &mut msgs);
}

fn build_seeds() -> Vec<Vec<u8>> {
    vec![
        br#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="fuzz" id="1" version="0" byteOrder="littleEndian"><types><enum name="Side" encodingType="uint8"><validValue name="Buy">1</validValue></enum><set name="Flags" encodingType="uint8"><choice name="A">0</choice></set><composite name="Decimal"><type name="mantissa" primitiveType="int64"/><type name="exponent" primitiveType="int8" presence="constant">-2</type></composite><composite name="groupSizeEncoding"><type name="blockLength" primitiveType="uint16"/><type name="numInGroup" primitiveType="uint16"/></composite><composite name="varStringEncoding"><type name="length" primitiveType="uint32"/><type name="varData" primitiveType="uint8" length="0" characterEncoding="UTF-8"/></composite><composite name="Nested"><ref name="d" type="Decimal" offset="0"/></composite></types><sbe:message name="Order" id="10"><field name="id" id="1" type="uint64"/><field name="side" id="2" type="Side"/><field name="price" id="3" type="Nested"/><group name="legs" id="4" dimensionType="groupSizeEncoding"><field name="legId" id="5" type="uint32"/></group><data name="note" id="6" type="varStringEncoding"/></sbe:message></sbe:messageSchema>"#.to_vec(),
    ]
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let dict: &[&[u8]] = &[
        b"<sbe:messageSchema ",
        b"<types>",
        b"</types>",
        b"<composite name=\"",
        b"</composite>",
        b"<ref name=\"a\" type=\"",
        b"<group name=\"g\" id=\"1\">",
        b"</group>",
        b"<field name=\"f\" id=\"1\" type=\"",
        b"<data name=\"d\" id=\"2\" type=\"",
        b"offset=\"0\"",
        b"length=\"0\"",
        b"presence=\"constant\"",
    ];
    aeron_fuzz::run_target("sbe_schema_xml", build_seeds(), dict, 2048, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
