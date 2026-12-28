// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.
//
// Unless required by applicable law or agreed to in writing,
// software distributed under these licenses is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the LICENSE-MIT and LICENSE-APACHE files for the specific language
// governing permissions and limitations under each license.

//! JSON values with `b64'<base64>'` markers for byte strings, not full crJSON documents.
//!
//! `to_json_b64` serializes directly to `serde_json::Value` so full `u64` JSON
//! assertion integers (`i64::MAX + 1..=u64::MAX`) are preserved while
//! `serialize_bytes` values still use `b64'<base64>'` markers. `from_json_b64`
//! uses `c2pa_cbor` and inherits its supported integer range.

use serde::{
    ser::{
        self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
        SerializeTupleStruct, SerializeTupleVariant,
    },
    Serialize, Serializer,
};
use serde_json::{Map, Number, Value};

use crate::{
    crypto::base64::{decode_b64_wrapped, encode_b64_wrapped},
    error::Result,
};

/// Converts serializable data to json_b64, representing byte strings as `b64'<base64>'`.
///
/// Serializes directly to `serde_json::Value` rather than round-tripping through
/// `c2pa_cbor::Value` so JSON assertions containing unsigned 64-bit integers
/// above `i64::MAX` (pending upstream `contentauth/c2pa-cbor#39`) are preserved
/// without error.
pub(crate) fn to_json_b64<T: Serialize>(value: T) -> Result<Value> {
    Ok(value.serialize(JsonB64Serializer)?)
}

// Convert serialized map keys to JSON object keys. Strings, numbers, and
// booleans match `cbor_key_to_string`; compound values render as JSON text.
// Note: `serialize_bytes` map keys serialize as `Value::String("b64'...'")`
// and therefore appear directly as unquoted `b64'<base64>'` keys (whereas
// `cbor_key_to_string` wraps `Cbor::Bytes` via `Value::to_string()`).
fn json_key_to_string(key: Value) -> String {
    match key {
        Value::String(s) => s,
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

struct JsonB64Serializer;

impl Serializer for JsonB64Serializer {
    type Ok = Value;
    type Error = serde_json::Error;
    type SerializeSeq = JsonB64Seq;
    type SerializeTuple = JsonB64Seq;
    type SerializeTupleStruct = JsonB64Seq;
    type SerializeTupleVariant = JsonB64TupleVariant;
    type SerializeMap = JsonB64Map;
    type SerializeStruct = JsonB64Struct;
    type SerializeStructVariant = JsonB64StructVariant;

    fn serialize_bool(self, v: bool) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i16(self, v: i16) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i32(self, v: i32) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i64(self, v: i64) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i128(self, v: i128) -> std::result::Result<Value, Self::Error> {
        if let Ok(i) = i64::try_from(v) {
            Ok(Value::Number(i.into()))
        } else if let Ok(u) = u64::try_from(v) {
            Ok(Value::Number(u.into()))
        } else {
            Err(ser::Error::custom("i128 out of JSON integer range"))
        }
    }

    fn serialize_u8(self, v: u8) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u16(self, v: u16) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u32(self, v: u32) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u64(self, v: u64) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u128(self, v: u128) -> std::result::Result<Value, Self::Error> {
        u64::try_from(v)
            .map(|u| Value::Number(u.into()))
            .map_err(|_| ser::Error::custom("u128 out of JSON integer range"))
    }

    fn serialize_f32(self, v: f32) -> std::result::Result<Value, Self::Error> {
        Ok(Number::from_f64(f64::from(v))
            .map(Value::Number)
            .unwrap_or(Value::Null))
    }

    fn serialize_f64(self, v: f64) -> std::result::Result<Value, Self::Error> {
        Ok(Number::from_f64(v)
            .map(Value::Number)
            .unwrap_or(Value::Null))
    }

    fn serialize_char(self, v: char) -> std::result::Result<Value, Self::Error> {
        Ok(Value::String(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> std::result::Result<Value, Self::Error> {
        Ok(Value::String(v.to_owned()))
    }

    fn serialize_bytes(self, v: &[u8]) -> std::result::Result<Value, Self::Error> {
        Ok(Value::String(encode_b64_wrapped(v)))
    }

    fn serialize_none(self) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(
        self,
        value: &T,
    ) -> std::result::Result<Value, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> std::result::Result<Value, Self::Error> {
        Ok(Value::String(variant.to_owned()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> std::result::Result<Value, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> std::result::Result<Value, Self::Error> {
        let mut map = Map::with_capacity(1);
        map.insert(variant.to_owned(), value.serialize(self)?);
        Ok(Value::Object(map))
    }

    fn serialize_seq(
        self,
        len: Option<usize>,
    ) -> std::result::Result<Self::SerializeSeq, Self::Error> {
        Ok(JsonB64Seq(Vec::with_capacity(len.unwrap_or(0))))
    }

    fn serialize_tuple(self, len: usize) -> std::result::Result<Self::SerializeTuple, Self::Error> {
        Ok(JsonB64Seq(Vec::with_capacity(len)))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(JsonB64Seq(Vec::with_capacity(len)))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeTupleVariant, Self::Error> {
        Ok(JsonB64TupleVariant {
            name: variant.to_owned(),
            vec: Vec::with_capacity(len),
        })
    }

    fn serialize_map(
        self,
        len: Option<usize>,
    ) -> std::result::Result<Self::SerializeMap, Self::Error> {
        Ok(JsonB64Map {
            map: Map::with_capacity(len.unwrap_or(0)),
            next_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeStruct, Self::Error> {
        Ok(JsonB64Struct(Map::with_capacity(len)))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeStructVariant, Self::Error> {
        Ok(JsonB64StructVariant {
            name: variant.to_owned(),
            map: Map::with_capacity(len),
        })
    }
}

struct JsonB64Seq(Vec<Value>);

impl SerializeSeq for JsonB64Seq {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Self::Error> {
        self.0.push(value.serialize(JsonB64Serializer)?);
        Ok(())
    }

    fn end(self) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Array(self.0))
    }
}

impl SerializeTuple for JsonB64Seq {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> std::result::Result<Value, Self::Error> {
        SerializeSeq::end(self)
    }
}

impl SerializeTupleStruct for JsonB64Seq {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> std::result::Result<Value, Self::Error> {
        SerializeSeq::end(self)
    }
}

struct JsonB64TupleVariant {
    name: String,
    vec: Vec<Value>,
}

impl SerializeTupleVariant for JsonB64TupleVariant {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Self::Error> {
        self.vec.push(value.serialize(JsonB64Serializer)?);
        Ok(())
    }

    fn end(self) -> std::result::Result<Value, Self::Error> {
        let mut map = Map::with_capacity(1);
        map.insert(self.name, Value::Array(self.vec));
        Ok(Value::Object(map))
    }
}

struct JsonB64Map {
    map: Map<String, Value>,
    next_key: Option<String>,
}

impl SerializeMap for JsonB64Map {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_key<T: ?Sized + Serialize>(
        &mut self,
        key: &T,
    ) -> std::result::Result<(), Self::Error> {
        if self.next_key.is_some() {
            return Err(ser::Error::custom(
                "serialize_key called twice without serialize_value",
            ));
        }
        let key_value = key.serialize(JsonB64Serializer)?;
        self.next_key = Some(json_key_to_string(key_value));
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Self::Error> {
        let key = self
            .next_key
            .take()
            .ok_or_else(|| ser::Error::custom("serialize_value called before serialize_key"))?;
        self.map.insert(key, value.serialize(JsonB64Serializer)?);
        Ok(())
    }

    fn end(self) -> std::result::Result<Value, Self::Error> {
        if self.next_key.is_some() {
            return Err(ser::Error::custom(
                "serialize_map ended with an unmatched key",
            ));
        }
        Ok(Value::Object(self.map))
    }
}

struct JsonB64Struct(Map<String, Value>);

impl SerializeStruct for JsonB64Struct {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> std::result::Result<(), Self::Error> {
        self.0
            .insert(key.to_owned(), value.serialize(JsonB64Serializer)?);
        Ok(())
    }

    fn end(self) -> std::result::Result<Value, Self::Error> {
        Ok(Value::Object(self.0))
    }
}

struct JsonB64StructVariant {
    name: String,
    map: Map<String, Value>,
}

impl SerializeStructVariant for JsonB64StructVariant {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> std::result::Result<(), Self::Error> {
        self.map
            .insert(key.to_owned(), value.serialize(JsonB64Serializer)?);
        Ok(())
    }

    fn end(self) -> std::result::Result<Value, Self::Error> {
        let mut outer = Map::with_capacity(1);
        outer.insert(self.name, Value::Object(self.map));
        Ok(Value::Object(outer))
    }
}

/// Converts input to CBOR, decoding json_b64 byte markers at any depth.
/// Only valid markers are decoded; other strings, numeric arrays, and map keys
/// retain their original types.
pub(crate) fn from_json_b64<T: Serialize>(value: T) -> Result<c2pa_cbor::Value> {
    fn decode_byte_strings(value: &mut c2pa_cbor::Value) {
        use c2pa_cbor::Value as Cbor;

        match value {
            Cbor::Text(text) => {
                if let Some(bytes) = decode_b64_wrapped(text) {
                    *value = Cbor::Bytes(bytes);
                }
            }
            Cbor::Array(array) => array.iter_mut().for_each(decode_byte_strings),
            Cbor::Map(map) => map.values_mut().for_each(decode_byte_strings),
            Cbor::Tag(_, inner) => decode_byte_strings(inner),
            _ => {}
        }
    }

    let mut value = c2pa_cbor::value::to_value(value)?;
    decode_byte_strings(&mut value);
    Ok(value)
}

/// Converts a decoded CBOR value to json_b64, not a full crJSON document.
///
/// Byte strings become `b64'<base64>'`-wrapped strings rather than JSON number
/// arrays. Tags are unwrapped, non-finite floats become null, and non-text map
/// keys are stringified. This is not a lossless mapping of arbitrary CBOR maps.
pub(crate) fn cbor_to_json_b64(value: c2pa_cbor::Value) -> Value {
    use c2pa_cbor::Value as Cbor;

    match value {
        Cbor::Null => Value::Null,
        Cbor::Bool(b) => Value::Bool(b),
        Cbor::Integer(i) => Value::Number(i.into()),
        Cbor::Float(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Cbor::Bytes(b) => Value::String(encode_b64_wrapped(&b)),
        Cbor::Text(s) => Value::String(s),
        Cbor::Array(a) => Value::Array(a.into_iter().map(cbor_to_json_b64).collect()),
        Cbor::Map(m) => {
            let mut obj = serde_json::Map::with_capacity(m.len());
            for (k, v) in m {
                obj.insert(cbor_key_to_string(k), cbor_to_json_b64(v));
            }
            Value::Object(obj)
        }
        Cbor::Tag(_, inner) => cbor_to_json_b64(*inner),
    }
}

fn cbor_key_to_string(key: c2pa_cbor::Value) -> String {
    use c2pa_cbor::Value as Cbor;

    match key {
        Cbor::Text(s) => s,
        Cbor::Integer(i) => i.to_string(),
        Cbor::Bool(b) => b.to_string(),
        other => cbor_to_json_b64(other).to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_bytes::ByteBuf;

    use super::*;

    #[test]
    fn byte_strings_round_trip() {
        #[derive(Serialize)]
        struct BytesAndArrays {
            bytes: ByteBuf,
            empty: ByteBuf,
            nested: Vec<ByteBuf>,
            values: Vec<i64>,
        }

        let data = BytesAndArrays {
            bytes: ByteBuf::from(vec![96, 128]),
            empty: ByteBuf::new(),
            nested: vec![ByteBuf::from(vec![0, 255]), ByteBuf::new()],
            values: vec![96, 384, -1],
        };
        let expected = c2pa_cbor::value::to_value(&data).unwrap();
        let json = to_json_b64(&data).unwrap();
        assert_eq!(from_json_b64(&json).unwrap(), expected);
        assert_eq!(from_json_b64(&data).unwrap(), expected);

        for bytes in [ByteBuf::new(), ByteBuf::from(vec![0, 255])] {
            let json = to_json_b64(&bytes).unwrap();
            assert_eq!(
                from_json_b64(json).unwrap(),
                c2pa_cbor::Value::Bytes(bytes.into_vec())
            );
        }
    }

    #[test]
    fn input_preserves_arrays_text_and_map_keys() {
        let json = serde_json::json!({
            "values": [96, 384],
            "empty": [],
            "nested": [[0, 255], {"values": [-1, 1.5]}],
            "plain": "AP8=",
            "invalid_marker": "b64'!'",
            "b64'AP8='": "unchanged"
        });
        assert_eq!(
            from_json_b64(&json).unwrap(),
            c2pa_cbor::value::to_value(&json).unwrap()
        );
    }

    #[test]
    fn json_values_match_serde_json() {
        let value = serde_json::json!({
            "null": null,
            "bool": true,
            "string": "metadata \u{1f5bc}",
            "minimum": i64::MIN,
            "maximum": i64::MAX,
            "float": 1.5,
            "arrays": [[], [0, 255, 384], {"nested": false}]
        });
        assert_eq!(to_json_b64(&value).unwrap(), value);
        assert_eq!(
            from_json_b64(&value).unwrap(),
            c2pa_cbor::value::to_value(&value).unwrap()
        );
    }

    #[test]
    fn unsupported_integers_return_errors_without_truncation() {
        for value in [1u64 << 63, u64::MAX] {
            assert_eq!(to_json_b64(value).unwrap(), Value::Number(value.into()));
            assert!(matches!(
                from_json_b64(value),
                Err(crate::Error::CborError(_))
            ));
        }
    }

    #[test]
    fn malformed_markers_remain_text() {
        for text in [
            "b64'!'",
            "b64'AA='",
            "b64'AB=='",
            "b64'AP8=",
            "AP8='",
            "b64'\u{1f5bc}'",
        ] {
            assert_eq!(
                from_json_b64(text).unwrap(),
                c2pa_cbor::Value::Text(text.to_owned())
            );
        }
    }

    #[test]
    fn large_byte_strings_round_trip() {
        for bytes in [(0..=255).collect::<Vec<u8>>(), vec![0xa5; 1024 * 1024]] {
            let json = to_json_b64(ByteBuf::from(bytes.clone())).unwrap();
            assert_eq!(from_json_b64(json).unwrap(), c2pa_cbor::Value::Bytes(bytes));
        }
    }

    #[test]
    fn nested_values_round_trip() {
        let mut value = c2pa_cbor::Value::Bytes(vec![0, 255]);
        for _ in 0..128 {
            value = c2pa_cbor::Value::Array(vec![value]);
        }
        let json = cbor_to_json_b64(value.clone());
        assert_eq!(from_json_b64(json).unwrap(), value);
    }

    #[test]
    fn tags_and_non_text_keys_keep_legacy_projection() {
        use c2pa_cbor::Value as Cbor;

        let value = Cbor::Map(
            [
                (Cbor::Integer(42), Cbor::Text("number key".to_owned())),
                (Cbor::Bool(false), Cbor::Bytes(vec![0, 255])),
                (
                    Cbor::Text("tag".to_owned()),
                    Cbor::Tag(0, Box::new(Cbor::Text("2026-11-02T00:00:00Z".to_owned()))),
                ),
            ]
            .into_iter()
            .collect(),
        );
        assert_eq!(
            cbor_to_json_b64(value),
            serde_json::json!({
                "42": "number key",
                "false": "b64'AP8='",
                "tag": "2026-11-02T00:00:00Z"
            })
        );
        for float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                cbor_to_json_b64(Cbor::Float(float)),
                serde_json::to_value(float).unwrap()
            );
        }
    }

    #[test]
    fn serialization_errors_are_propagated() {
        struct Invalid;
        impl Serialize for Invalid {
            fn serialize<S: serde::Serializer>(
                &self,
                _: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("deliberate serialization error"))
            }
        }
        assert!(to_json_b64(Invalid)
            .unwrap_err()
            .to_string()
            .contains("deliberate serialization error"));
        assert!(from_json_b64(Invalid)
            .unwrap_err()
            .to_string()
            .contains("deliberate serialization error"));
    }

    #[test]
    fn to_json_b64_handles_128bit_integers_nonfinite_floats_enums_and_non_string_keys() {
        use std::collections::BTreeMap;

        // i128 / u128 in-range and out-of-range
        assert_eq!(
            to_json_b64(i64::MIN as i128).unwrap(),
            Value::Number(i64::MIN.into())
        );
        assert_eq!(
            to_json_b64(u64::MAX as i128).unwrap(),
            Value::Number(u64::MAX.into())
        );
        assert_eq!(
            to_json_b64(u64::MAX as u128).unwrap(),
            Value::Number(u64::MAX.into())
        );
        assert!(to_json_b64(i128::MIN).is_err());
        assert!(to_json_b64(i128::MAX).is_err());
        assert!(to_json_b64(u128::MAX).is_err());

        // Non-finite f32 / f64 normalize to JSON null, matching serde_json::to_value
        for f in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(to_json_b64(f).unwrap(), Value::Null);
        }
        for f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(to_json_b64(f).unwrap(), Value::Null);
        }

        // All four serde enum variant shapes
        #[derive(Serialize)]
        enum Variant {
            Unit,
            Newtype(ByteBuf),
            Tuple(u64, ByteBuf),
            Struct { large: u64, raw: ByteBuf },
        }
        assert_eq!(
            to_json_b64(Variant::Unit).unwrap(),
            serde_json::json!("Unit")
        );
        assert_eq!(
            to_json_b64(Variant::Newtype(ByteBuf::from(vec![0, 255]))).unwrap(),
            serde_json::json!({"Newtype": "b64'AP8='"})
        );
        assert_eq!(
            to_json_b64(Variant::Tuple(u64::MAX, ByteBuf::from(vec![1]))).unwrap(),
            serde_json::json!({"Tuple": [u64::MAX, "b64'AQ=='"]})
        );
        assert_eq!(
            to_json_b64(Variant::Struct {
                large: u64::MAX,
                raw: ByteBuf::from(vec![2]),
            })
            .unwrap(),
            serde_json::json!({"Struct": {"large": u64::MAX, "raw": "b64'Ag=='"}})
        );

        // Non-string map keys (integer, bool, ByteBuf)
        let mut int_map = BTreeMap::new();
        int_map.insert(42i64, "num");
        assert_eq!(
            to_json_b64(int_map).unwrap(),
            serde_json::json!({"42": "num"})
        );

        let mut bool_map = BTreeMap::new();
        bool_map.insert(false, ByteBuf::from(vec![0, 255]));
        assert_eq!(
            to_json_b64(bool_map).unwrap(),
            serde_json::json!({"false": "b64'AP8='"})
        );

        let mut bytes_map = BTreeMap::new();
        bytes_map.insert(ByteBuf::from(vec![0, 255]), "bin-key");
        assert_eq!(
            to_json_b64(bytes_map).unwrap(),
            serde_json::json!({"b64'AP8='": "bin-key"})
        );
    }

    #[test]
    fn to_json_b64_rejects_malformed_map_key_value_sequences() {
        struct DuplicateKey;
        impl Serialize for DuplicateKey {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                let mut map = s.serialize_map(Some(1))?;
                map.serialize_key("a")?;
                map.serialize_key("b")?;
                map.end()
            }
        }
        struct TrailingKey;
        impl Serialize for TrailingKey {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                let mut map = s.serialize_map(Some(1))?;
                map.serialize_key("dangling")?;
                map.end()
            }
        }
        struct ValueBeforeKey;
        impl Serialize for ValueBeforeKey {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                let mut map = s.serialize_map(Some(1))?;
                map.serialize_value("orphan")?;
                map.end()
            }
        }
        assert!(to_json_b64(DuplicateKey).is_err());
        assert!(to_json_b64(TrailingKey).is_err());
        assert!(to_json_b64(ValueBeforeKey).is_err());
    }
}
