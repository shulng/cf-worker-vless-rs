use super::*;

#[test]
fn written_frames_remain_replayable_before_a_reply() {
    let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4], vec![5]]);
    assert_eq!(replay.front(), Some(&[1, 2][..]));
    replay.commit();
    assert_eq!(
        replay.into_frames(),
        Some(vec![vec![1, 2], vec![3, 4], vec![5]])
    );
    let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4], vec![5]]);
    replay.commit();
    assert_eq!(replay.front(), Some(&[3, 4][..]));
    assert_eq!(replay.saved.len(), 3);
    replay.commit();
    assert_eq!(replay.front(), Some(&[5][..]));
    replay.commit();
    assert_eq!(replay.front(), None);
    assert_eq!(replay.saved.len(), 3);
    let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4], vec![5]]);
    replay.commit();
    replay.signal().mark_replied();
    assert_eq!(replay.front(), Some(&[3, 4][..]));
    assert_eq!(replay.saved.len(), 3);
    replay.commit();
    assert_eq!(replay.front(), Some(&[5][..]));
    replay.commit();
    assert_eq!(replay.front(), None);
    assert!(replay.saved.is_empty());
    assert!(replay.into_frames().is_none());
}

#[test]
fn reply_before_first_write_still_delivers_accepted_frames() {
    let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4]]);
    replay.signal().mark_replied();
    assert_eq!(replay.front(), Some(&[1, 2][..]));
    replay.commit();
    assert_eq!(replay.front(), Some(&[3, 4][..]));
    replay.commit();
    assert_eq!(replay.front(), None);
    assert!(replay.saved.is_empty());
    assert_eq!(replay.retain(vec![9]), Err(vec![9]));
    assert!(replay.into_frames().is_none());
}

#[test]
fn cancelled_write_stays_queued_and_written_frames_remain_replayable() {
    let mut replay = Replay::new(vec![]);
    assert!(replay.retain(vec![1, 2]).is_ok());
    assert_eq!(replay.front(), Some(&[1, 2][..]));
    assert_eq!(replay.front(), Some(&[1, 2][..]));
    replay.commit();
    assert_eq!(replay.front(), None);
    assert_eq!(replay.into_frames(), Some(vec![vec![1, 2]]));
}

#[test]
fn new_frames_bypass_queue_after_reply_and_empty_frames_are_ignored() {
    let mut replay = Replay::new(vec![vec![7]]);
    assert!(replay.retain(vec![]).is_ok());
    assert_eq!(replay.front(), Some(&[7][..]));
    replay.commit();
    replay.signal().mark_replied();
    assert_eq!(replay.retain(vec![8]), Err(vec![8]));
    assert!(replay.into_frames().is_none());
}

#[test]
fn large_frames_are_retained_in_place() {
    let mut replay = Replay::new(vec![]);
    let payload = vec![7; 5 * 1024 * 1024];
    let address = payload.as_ptr();
    assert!(replay.retain(payload).is_ok());
    assert_eq!(replay.front().unwrap().len(), 5 * 1024 * 1024);
    assert_eq!(replay.front().unwrap().as_ptr(), address);
    replay.commit();
    assert!(replay.front().is_none());
    assert_eq!(replay.saved.len(), 1);
}

#[test]
fn backlog_accepts_more_than_256_frames_and_4_mib() {
    let mut replay = Replay::new(vec![]);
    for index in 0..257u16 {
        let fill = u8::try_from(index % 256).expect("value fits in u8");
        assert!(replay.retain(vec![fill; 20 * 1024]).is_ok());
    }
    assert_eq!(replay.saved.len(), 257);
    assert!(replay.saved.iter().map(Vec::len).sum::<usize>() > 4 * 1024 * 1024);
    assert_eq!(replay.front().unwrap().len(), 20 * 1024);
    replay.commit();
    assert_eq!(replay.saved.len(), 257);
    assert_eq!(replay.front().unwrap().len(), 20 * 1024);
}
