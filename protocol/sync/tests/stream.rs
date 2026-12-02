use neco_atproto_sync::decode::{RawFrame, RawFrameKind};
use neco_atproto_sync::helper::SubscribeReposKind;
use neco_atproto_sync::stream::{FrameSource, VecFrameSource};

#[test]
fn vec_frame_source_returns_owned_frames_in_order() {
    let frames = vec![
        RawFrame::new(
            RawFrameKind::Message(SubscribeReposKind::Info),
            b"one".to_vec(),
        ),
        RawFrame::new(
            RawFrameKind::Message(SubscribeReposKind::Commit),
            b"two".to_vec(),
        ),
    ];
    let mut source = VecFrameSource::new(frames);

    let first = source.next_frame().unwrap().unwrap();
    let second = source.next_frame().unwrap().unwrap();
    let end = source.next_frame().unwrap();

    assert_eq!(first.payload(), b"one");
    assert_eq!(second.payload(), b"two");
    assert_eq!(end, None);
}
