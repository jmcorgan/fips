//! Tests for `../agent_proto.rs`: the daemon-agent wire protocol.

use super::*;

fn addr(n: u8) -> BleAddr {
    BleAddr {
        adapter: RADIO_ADAPTER.to_string(),
        device: [0x02, 1, 2, 3, 4, n],
    }
}

fn every_frame() -> Vec<Frame> {
    vec![
        Frame::Connect {
            id: -7,
            addr: addr(1),
            psm: 0x00C1,
        },
        Frame::StartAdvertising { psm: 0x0085 },
        Frame::StopAdvertising,
        Frame::StartScanning,
        Frame::StopScanning,
        Frame::Close { ch: 9 },
        Frame::Send {
            ch: 9,
            data: b"out".to_vec(),
        },
        Frame::Send {
            ch: 9,
            data: vec![],
        },
        Frame::Busy,
        Frame::Hello {
            version: VERSION,
            psm: 0x00C0,
        },
        Frame::Inbound {
            ch: 3,
            addr: addr(2),
            mtu: 2048,
        },
        Frame::ConnectResult {
            id: 42,
            ok: true,
            ch: 4,
            addr: addr(3),
            mtu: 512,
        },
        Frame::ConnectResult {
            id: 43,
            ok: false,
            ch: 0,
            addr: addr(3),
            mtu: 0,
        },
        Frame::Scan {
            addr: addr(4),
            psm: Some(0x0080),
            rssi: Some(-71),
        },
        Frame::Scan {
            addr: addr(4),
            psm: None,
            rssi: None,
        },
        Frame::Recv {
            ch: 3,
            data: vec![0; 2048],
        },
        Frame::Closed { ch: 3 },
        Frame::Credit {
            ch: 3,
            bytes: 32 * 1024,
        },
    ]
}

#[test]
fn every_frame_round_trips() {
    for frame in every_frame() {
        let wire = frame.encode();
        let len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        assert_eq!(len, wire.len() - 4, "{frame:?}");
        assert_eq!(Frame::decode(&wire[4..]).unwrap(), frame);
    }
}

#[test]
fn a_stream_of_frames_reads_back_in_order() {
    let wire: Vec<u8> = every_frame().iter().flat_map(Frame::encode).collect();
    let mut r = std::io::Cursor::new(wire);
    for frame in every_frame() {
        assert_eq!(read_frame(&mut r).unwrap(), Some(frame));
    }
    assert_eq!(read_frame(&mut r).unwrap(), None, "clean end of stream");
}

#[tokio::test]
async fn the_async_reader_agrees() {
    let wire: Vec<u8> = every_frame().iter().flat_map(Frame::encode).collect();
    let mut r = std::io::Cursor::new(wire);
    for frame in every_frame() {
        assert_eq!(read_frame_async(&mut r).await.unwrap(), Some(frame));
    }
    assert_eq!(read_frame_async(&mut r).await.unwrap(), None);
}

#[test]
fn truncated_and_unknown_frames_are_rejected() {
    assert!(Frame::decode(&[]).is_err());
    assert!(Frame::decode(&[tag::CLOSE, 0, 0]).is_err());
    assert!(Frame::decode(&[0xEE]).is_err());
}

#[test]
fn an_oversized_length_is_rejected_before_allocating() {
    let mut r = std::io::Cursor::new(u32::MAX.to_be_bytes().to_vec());
    assert_eq!(
        read_frame(&mut r).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn a_first_frame_longer_than_a_hello_is_rejected_before_allocating() {
    let wire = Frame::Recv {
        ch: 1,
        data: vec![0; 64],
    }
    .encode();
    let mut r = std::io::Cursor::new(wire);
    assert_eq!(
        read_frame_limited(&mut r, MAX_HELLO_FRAME)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let hello = Frame::Hello {
        version: VERSION,
        psm: 0x00C0,
    }
    .encode();
    assert!(hello.len() - 4 <= MAX_HELLO_FRAME);
}

#[test]
fn a_stream_cut_mid_frame_is_an_error_not_a_clean_end() {
    let mut wire = Frame::Closed { ch: 1 }.encode();
    wire.truncate(wire.len() - 1);
    assert!(read_frame(&mut std::io::Cursor::new(wire)).is_err());
}
