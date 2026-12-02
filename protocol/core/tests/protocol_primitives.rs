use neco_atproto_core::*;

#[test]
fn syntax_normalization_and_owned_failure() {
    assert!(Did::new("did:method:val%zz").is_ok());
    let error = Did::new("did:method:val%").unwrap_err();
    assert_eq!(error.input(), "did:method:val%");
    assert_eq!(error.condition(), &DidCondition::InvalidIdentifier);
    assert!(Did::new(format!("did:m:{}", "a".repeat(2042))).is_ok());
    assert!(Did::new(format!("did:m:{}", "a".repeat(2043))).is_err());
    assert_eq!(
        Handle::new("ALICE.Example").unwrap().as_str(),
        "alice.example"
    );
    assert!(Handle::new("alice.1example").is_err());
    assert_eq!(
        Nsid::new("Com.Example.fooBar").unwrap().as_str(),
        "com.example.fooBar"
    );
    assert_eq!(
        AtUri::new("at://ALICE.Example/App.Test.Record/CaseKey")
            .unwrap()
            .as_str(),
        "at://alice.example/app.test.Record/CaseKey"
    );
    assert!(RecordKey::new(".").is_err());
    assert!(RecordKey::new("..").is_err());
    assert!(RecordKey::new("a".repeat(512)).is_ok());
    assert!(RecordKey::new("a".repeat(513)).is_err());
    assert!(matches!(
        AtIdentifier::new("alice.example").unwrap(),
        AtIdentifier::Handle(_)
    ));
    assert!(matches!(
        AtIdentifier::new("did:m:example").unwrap(),
        AtIdentifier::Did(_)
    ));
}

#[test]
fn explicit_tid_is_deterministic_and_monotonic() {
    let first = Tid::next(None, 100, 1023).unwrap();
    assert_eq!(first, Tid::next(None, 100, 1023).unwrap());
    for clock in [99, 100, 101] {
        let next = Tid::next(Some(&first), clock, 0).unwrap();
        assert!(next.as_str() > first.as_str());
        assert_eq!(next, Tid::next(Some(&first), clock, 0).unwrap());
    }
    assert!(Tid::new("2Ĳ2222222222").is_err());
    assert!(Tid::next(None, 0, 1024).is_err());
    assert!(Tid::next(None, 1 << 53, 0).is_err());
    let last = Tid::next(None, (1 << 53) - 1, 0).unwrap();
    assert_eq!(
        Tid::next(Some(&last), 0, 0).unwrap_err().condition(),
        &TidCondition::TimestampOverflow
    );
}

#[test]
fn datetime_preserves_spelling_and_exact_utc_fraction() {
    let value = "0000-06-01T12:00:00+01:00";
    assert_eq!(Datetime::new(value).unwrap().as_str(), value);
    assert!(Datetime::new("000é-1-01T00:00:00Z").is_err());
    assert!(Datetime::new("0000-01-01T00:00:00+01:00").is_err());
    assert!(Datetime::new("9999-12-31T23:00:00-01:00").is_err());
    let a = Datetime::new("2024-01-01T00:00:00.000000000000000000001Z").unwrap();
    let b = Datetime::new("2023-12-31T23:00:00.000000000000000000002-01:00").unwrap();
    assert_eq!(a.compare(&b), std::cmp::Ordering::Less);
    let start = Datetime::new("2024-01-01T00:00:00.001Z").unwrap();
    for (end, expected) in [
        ("2024-01-04T00:00:00.000Z", true),
        ("2024-01-04T00:00:00.001Z", true),
        ("2024-01-04T00:00:00.002Z", false),
    ] {
        assert_eq!(
            Datetime::new(end)
                .unwrap()
                .within_seconds_after(&start, 72 * 3600),
            expected
        );
    }
}

#[test]
fn language_observes_well_formed_grammar() {
    for valid in [
        "en",
        "zh-cmn-Hans-CN",
        "de-CH-1901",
        "x-private",
        "i-klingon",
        "en-a-abc-x-private",
        "zz-ZZ",
    ] {
        assert_eq!(Language::new(valid).unwrap().as_str(), valid);
    }
    for invalid in [
        "en-a",
        "en-1",
        "en-a-abc-a-def",
        "de-1901-1901",
        "x",
        "en--US",
        "en-1234-abc",
    ] {
        assert!(Language::new(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn cid_metadata_has_one_contract() {
    for codec in [neco_cid::Codec::Raw, neco_cid::Codec::DagCbor] {
        let value = neco_cid::Cid::compute(codec, b"content")
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower);
        assert_eq!(Cid::new(&value).unwrap().as_str(), value);
    }
    for bytes in [
        vec![0, 0x55, 0x12, 32],
        vec![1, 0x70, 0x12, 32],
        vec![1, 0x55, 0x13, 32],
        vec![1, 0x55, 0x12, 31],
    ] {
        let mut bytes = bytes;
        bytes.extend([0; 32]);
        let value = format!("b{}", neco_cid::base32lower_encode(&bytes));
        assert!(Cid::new(value).is_err());
    }
}

#[test]
fn all_string_wire_decoders_use_the_validating_constructor() {
    fn check<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(
        input: &str,
        expected: &str,
    ) {
        let wire = serde_json::to_string(input).unwrap();
        let value: T = serde_json::from_str(&wire).unwrap();
        let encoded = serde_json::to_string(&value).unwrap();
        assert_eq!(serde_json::from_str::<String>(&encoded).unwrap(), expected);
        assert_eq!(value, serde_json::from_str::<T>(&encoded).unwrap());
    }
    check::<Did>("did:method:val%zz", "did:method:val%zz");
    check::<Handle>("ALICE.Example", "alice.example");
    check::<Nsid>("Com.Example.fooBar", "com.example.fooBar");
    check::<AtUri>(
        "at://ALICE.Example/App.Test.Record/CaseKey",
        "at://alice.example/app.test.Record/CaseKey",
    );
    check::<Tid>("3jqfcqzm3fo2j", "3jqfcqzm3fo2j");
    check::<RecordKey>("CaseKey", "CaseKey");
    check::<Cid>(
        "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
    );
    check::<Datetime>(
        "0000-06-01T12:00:00.1234567890123456789+01:00",
        "0000-06-01T12:00:00.1234567890123456789+01:00",
    );
    check::<Language>("x-private", "x-private");
    check::<AtIdentifier>("ALICE.Example", "alice.example");
    assert!(serde_json::from_str::<Tid>("\"2Ĳ2222222222\"").is_err());
    assert!(serde_json::from_str::<Did>("\"did:m:end%\"").is_err());
    assert!(serde_json::from_str::<Language>("\"en-a\"").is_err());
    assert_eq!(
        Tid::next(None, 0, 1024).unwrap_err().operation(),
        "Tid::next"
    );
}

#[test]
fn exact_duration_window_rejects_negative_and_over_limit_fractions() {
    let earlier = Datetime::new("2024-01-01T00:00:00.2Z").unwrap();
    for (instant, expected) in [
        ("2024-01-01T00:00:00.2Z", true),
        ("2024-01-01T00:00:00.1Z", false),
        ("2024-01-01T00:00:00.3Z", false),
    ] {
        assert_eq!(
            Datetime::new(instant)
                .unwrap()
                .within_seconds_after(&earlier, 0),
            expected
        );
    }
    let earlier = Datetime::new("2024-01-01T00:00:00.1Z").unwrap();
    assert!(!Datetime::new("2024-01-01T00:00:00.2Z")
        .unwrap()
        .within_seconds_after(&earlier, 0));
    let earlier = Datetime::new("2024-01-01T00:00:00.123456789012345678901Z").unwrap();
    for (instant, limit, expected) in [
        ("2024-01-01T01:00:00.123456789012345678901+01:00", 0, true),
        ("2024-01-01T00:00:00.123456789012345678900Z", 0, false),
        ("2024-01-01T00:00:00.123456789012345678902Z", 0, false),
        ("2024-01-01T00:00:01.123456789012345678900Z", 1, true),
        ("2024-01-01T00:00:01.123456789012345678901Z", 1, true),
        ("2024-01-01T00:00:01.123456789012345678902Z", 1, false),
    ] {
        assert_eq!(
            Datetime::new(instant)
                .unwrap()
                .within_seconds_after(&earlier, limit),
            expected
        );
    }
}
