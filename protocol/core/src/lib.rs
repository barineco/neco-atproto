mod did;
pub use did::*;

mod handle;
pub use handle::*;

mod nsid;
pub use nsid::*;

mod tid;
pub use tid::*;

mod record_key;
pub use record_key::*;

mod cid;
pub use cid::*;

mod datetime;
pub use datetime::*;

mod language;
pub use language::*;

mod at_identifier;
pub use at_identifier::*;

mod at_uri;
pub use at_uri::*;

macro_rules! string_wire {
    ($($ty:ty),* $(,)?) => {$(
        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let input = <String as serde::Deserialize>::deserialize(deserializer)?;
                Self::new(input).map_err(serde::de::Error::custom)
            }
        }
    )*};
}

string_wire!(
    Did,
    Handle,
    Nsid,
    AtUri,
    Tid,
    RecordKey,
    Cid,
    Datetime,
    Language,
    AtIdentifier
);

#[cfg(test)]
mod tests {
    use super::{
        AtIdentifier, AtUri, AtUriCondition, Cid, CidCondition, Datetime, DatetimeCondition, Did,
        DidCondition, Handle, HandleCondition, Language, LanguageCondition, Nsid, NsidCondition,
        RecordKey, RecordKeyCondition, Tid, TidCondition,
    };

    #[test]
    fn accepts_valid_did() {
        let did = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
        assert_eq!(did.as_str(), "did:plc:z72i7hdynmk6r22z27h6tvur");
    }

    #[test]
    fn rejects_missing_prefix() {
        let error = Did::new("plc:z72i7hdynmk6r22z27h6tvur").unwrap_err();
        assert_eq!(error.condition(), &DidCondition::MissingPrefix);
    }

    #[test]
    fn rejects_empty_method() {
        let error = Did::new("did:").unwrap_err();
        assert_eq!(error.condition(), &DidCondition::MissingMethod);
    }

    #[test]
    fn rejects_missing_identifier() {
        let error = Did::new("did:plc:").unwrap_err();
        assert_eq!(error.condition(), &DidCondition::MissingIdentifier);
    }

    #[test]
    fn accepts_valid_handle() {
        let handle = Handle::new("bsky.app").unwrap();
        assert_eq!(handle.as_str(), "bsky.app");
    }

    #[test]
    fn rejects_handle_without_tld() {
        let error = Handle::new("bsky").unwrap_err();
        assert_eq!(error.condition(), &HandleCondition::NotEnoughSegments);
    }

    #[test]
    fn canonicalizes_official_uppercase_handle_vector() {
        let handle = Handle::new("A.ISI.EDU").unwrap();
        assert_eq!(handle.as_str(), "a.isi.edu");
    }

    #[test]
    fn accepts_valid_nsid() {
        let nsid = Nsid::new("com.atproto.repo").unwrap();
        assert_eq!(nsid.as_str(), "com.atproto.repo");
    }

    #[test]
    fn rejects_nsid_with_too_few_segments() {
        let error = Nsid::new("atproto.repo").unwrap_err();
        assert_eq!(error.condition(), &NsidCondition::NotEnoughSegments);
    }

    #[test]
    fn rejects_nsid_with_invalid_name() {
        let error = Nsid::new("com.atproto.repo!").unwrap_err();
        assert_eq!(error.condition(), &NsidCondition::InvalidName);
    }

    #[test]
    fn accepts_valid_tid() {
        let tid = Tid::new("3jqfcqzm3fo2j").unwrap();
        assert_eq!(tid.as_str(), "3jqfcqzm3fo2j");
    }

    #[test]
    fn tid_next_returns_valid_tid() {
        let tid = Tid::next(None, 1_000_000, 42).unwrap();

        assert_eq!(tid.as_str().len(), 13);
        assert!(Tid::new(tid.as_str()).is_ok());
    }

    #[test]
    fn rejects_tid_with_wrong_length() {
        let error = Tid::new("3jqfcqzm3fo2").unwrap_err();
        assert_eq!(error.condition(), &TidCondition::InvalidLength);
    }

    #[test]
    fn rejects_tid_with_invalid_character() {
        let error = Tid::new("3jqfcqzm3fo2!").unwrap_err();
        assert_eq!(error.condition(), &TidCondition::InvalidCharacter);
    }

    #[test]
    fn accepts_valid_record_key() {
        let record_key = RecordKey::new("self").unwrap();
        assert_eq!(record_key.as_str(), "self");
    }

    #[test]
    fn rejects_record_key_with_slash() {
        let error = RecordKey::new("feed/post").unwrap_err();
        assert_eq!(error.condition(), &RecordKeyCondition::InvalidCharacter);
    }

    #[test]
    fn rejects_record_key_dot_segments() {
        let error = RecordKey::new("..").unwrap_err();
        assert_eq!(error.condition(), &RecordKeyCondition::ReservedValue);
    }

    #[test]
    fn accepts_decodable_cid() {
        let cid = Cid::new("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku").unwrap();
        assert_eq!(
            cid.as_str(),
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
        );
    }

    #[test]
    fn rejects_cid_without_multibase_prefix() {
        let error = Cid::new("Qmabcdef").unwrap_err();
        assert_eq!(error.condition(), &CidCondition::MissingMultibasePrefix);
    }

    #[test]
    fn rejects_undecodable_cid() {
        let error =
            Cid::new("bafyreidj5pwnr7x2h6pl2z2fy4b5f2m4d2d4e5f6g7h8i9j0k1l2m3n4").unwrap_err();
        assert!(matches!(error.condition(), CidCondition::InvalidCid(_)));
    }

    #[test]
    fn accepts_valid_datetime() {
        let datetime = Datetime::new("2024-04-01T12:34:56Z").unwrap();
        assert_eq!(datetime.as_str(), "2024-04-01T12:34:56Z");
    }

    #[test]
    fn rejects_datetime_with_invalid_month() {
        let error = Datetime::new("2024-13-01T12:34:56Z").unwrap_err();
        assert_eq!(error.condition(), &DatetimeCondition::InvalidDate);
    }

    #[test]
    fn rejects_datetime_without_timezone() {
        let error = Datetime::new("2024-04-01T12:34:56").unwrap_err();
        assert_eq!(error.condition(), &DatetimeCondition::MissingTimeZone);
    }

    #[test]
    fn accepts_valid_language() {
        let language = Language::new("ja-JP").unwrap();
        assert_eq!(language.as_str(), "ja-JP");
    }

    #[test]
    fn rejects_language_with_empty_subtag() {
        let error = Language::new("ja--JP").unwrap_err();
        assert_eq!(error.condition(), &LanguageCondition::EmptySubtag);
    }

    #[test]
    fn accepts_did_at_identifier() {
        let identifier = AtIdentifier::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
        assert_eq!(identifier.as_str(), "did:plc:z72i7hdynmk6r22z27h6tvur");
    }

    #[test]
    fn accepts_handle_at_identifier() {
        let identifier = AtIdentifier::new("bsky.app").unwrap();
        assert_eq!(identifier.as_str(), "bsky.app");
    }

    #[test]
    fn accepts_valid_at_uri() {
        let uri =
            AtUri::new("at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3jqfcqzm3fo2j")
                .unwrap();
        assert_eq!(
            uri.as_str(),
            "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3jqfcqzm3fo2j"
        );
        assert_eq!(uri.authority().as_str(), "did:plc:z72i7hdynmk6r22z27h6tvur");
        assert_eq!(uri.collection().unwrap().as_str(), "app.bsky.feed.post");
        assert_eq!(uri.record_key().unwrap().as_str(), "3jqfcqzm3fo2j");
    }

    #[test]
    fn canonicalizes_handle_authority_and_preserves_path_case() {
        let uri = AtUri::new("at://Alice.Example/App.Test.Record/CaseKey").unwrap();
        assert_eq!(uri.as_str(), "at://alice.example/app.test.Record/CaseKey");
        assert_eq!(uri.authority().as_str(), "alice.example");
        assert_eq!(uri.collection().unwrap().as_str(), "app.test.Record");
        assert_eq!(uri.record_key().unwrap().as_str(), "CaseKey");
    }

    #[test]
    fn preserves_did_authority_and_path_case() {
        let uri = AtUri::new("at://did:plc:AbC/App.Test.Record/CaseKey").unwrap();
        assert_eq!(uri.as_str(), "at://did:plc:AbC/app.test.Record/CaseKey");
    }

    #[test]
    fn rejects_at_uri_without_prefix() {
        let error = AtUri::new("did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3jqfcqzm3fo2j")
            .unwrap_err();
        assert_eq!(error.condition(), &AtUriCondition::MissingPrefix);
    }

    #[test]
    fn rejects_at_uri_with_record_key_without_collection() {
        let error = AtUri::new("at://did:plc:z72i7hdynmk6r22z27h6tvur//3jqfcqzm3fo2j").unwrap_err();
        assert_eq!(error.condition(), &AtUriCondition::MissingCollection);
    }

    #[test]
    fn datetime_invalid_date_names_condition() {
        let error = Datetime::new("2026-1-1T00:00:00Z").unwrap_err();
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.condition(), &DatetimeCondition::InvalidDate);
    }

    #[test]
    fn datetime_month_out_of_range_names_condition() {
        let error = Datetime::new("2026-13-01T00:00:00Z").unwrap_err();
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.condition(), &DatetimeCondition::InvalidDate);
    }

    #[test]
    fn tid_invalid_character_names_condition() {
        let error = Tid::new("222222222222!").unwrap_err();
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.condition(), &TidCondition::InvalidCharacter);
    }

    #[test]
    fn handle_not_enough_segments_names_condition() {
        let error = Handle::new("localhost").unwrap_err();
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.condition(), &HandleCondition::NotEnoughSegments);
    }

    #[test]
    fn nsid_not_enough_segments_names_condition() {
        let error = Nsid::new("com").unwrap_err();
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.condition(), &NsidCondition::NotEnoughSegments);
    }

    #[test]
    fn at_uri_missing_authority_names_condition() {
        let error = AtUri::new("at:///x").unwrap_err();
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.condition(), &AtUriCondition::MissingAuthority);
    }

    #[test]
    fn at_uri_missing_prefix_names_condition() {
        let error = AtUri::new("https://example.com").unwrap_err();
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.condition(), &AtUriCondition::MissingPrefix);
    }
}
