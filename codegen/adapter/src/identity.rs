pub fn escape_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

pub fn child_pointer(parent: &str, segment: &str) -> String {
    format!("{parent}/{}", escape_pointer_segment(segment))
}

pub fn definition_id(document: &str, name: &str) -> String {
    if name == "main" {
        document.to_owned()
    } else {
        format!("{document}#{name}")
    }
}

pub fn type_id(definition: &str, pointer: &str) -> String {
    format!("{definition}@{pointer}")
}

pub fn valid_nsid(identity: &str) -> bool {
    let parts: Vec<_> = identity.split('.').collect();
    if parts.len() < 3 || identity.len() > 317 {
        return false;
    }
    let authority = &parts[..parts.len() - 1];
    if authority.join(".").len() > 253 {
        return false;
    }
    authority
        .first()
        .is_some_and(|part| part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic))
        && authority.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && parts.last().is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 63
                && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && name.bytes().all(|c| c.is_ascii_alphanumeric())
        })
}
