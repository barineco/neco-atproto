use necoherence::exact_json::JsonValue;

pub trait JsonValueExt {
    fn get(&self, key: &str) -> Option<&JsonValue>;
    fn as_str(&self) -> Option<&str>;
    fn as_array(&self) -> Option<&[JsonValue]>;
    fn as_object(&self) -> Option<&[(String, JsonValue)]>;
    fn as_bool(&self) -> Option<bool>;
    fn as_u64(&self) -> Option<u64>;
    fn is_null(&self) -> bool;
}

impl JsonValueExt for JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Arr(value) => Some(value),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Obj(value) => Some(value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(value) => necoherence::Natural::try_from_integer(value)
                .ok()
                .and_then(|nat| u64::try_from(&nat).ok()),
            _ => None,
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}
