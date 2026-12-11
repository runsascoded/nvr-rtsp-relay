import io
from datetime import datetime
import struct
import time

import pytest

from relay.backends.base import get_backend
from relay.backends.hikvision import HikvisionClient
from relay.backends import hikvision_client
from relay.backends.hikvision_client import HikvisionPrivateClient
from relay.backends.hikvision_media import ProgramStream, RTPPacket, RTPReader, _parse_rtp, read_rtp
from relay.backends.hikvision_protocol import (
    DeviceSession, HikvisionProtocolError, LogEntry, Recording, _command_checksum, _download_request, _find_request,
    _log_request, _login_proof,
)
from relay.config import Config


def test_hikvision_defaults_to_python_and_can_select_native_sdk():
    env = {'HOST': 'recorder', 'USERNAME': 'viewer', 'PASSWORD': 'example', 'VENDOR': 'hik'}
    default = Config.from_env(env)
    legacy = Config.from_env(env | {'HIKVISION_TRANSPORT': 'sdk'})
    default_backend = get_backend(default.vendor, hikvision_transport=default.hikvision_transport)
    legacy_backend = get_backend(legacy.vendor, hikvision_transport=legacy.hikvision_transport)
    assert default_backend.client_factory is HikvisionPrivateClient
    assert legacy_backend.client_factory is HikvisionClient


def test_login_proof():
    proof = _login_proof(b'viewer', b'example', b'0' * 32, b'f' * 64)
    assert proof.hex() == (
        '668a1f24f894e50f97100a3fd3099cf1'
        '00000000000000000000000000000000'
        '4fc9041f3943c8d6cb8b2537bc79e251'
    )


def test_unsalted_login_proof():
    # HCNetSDK 6.1.11.40's answer to this challenge in the unsalted (144-byte, status 0x00000063) mode.
    proof = _login_proof(b'viewer', b'example', b'fdd4c429949ede8aeb808bd6540aa348', None)
    assert proof.hex() == (
        '365a860ffc2f0287d1eba0cc818e3a1e'
        '00000000000000000000000000000000'
        '9563f9332fb88b9599205f322b3c46cd'
    )


def test_preview_checksum():
    nonce = 0x12345678
    client_id = bytes.fromhex('020304050607')
    key = b'0123456789abcdef'
    assert _command_checksum(0x10203040, nonce, 0x30000, client_id, key, 123456) == 0x6B643975


def test_read_rtp_handles_split_tcp_reads_extension_and_padding():
    class Socket(io.BytesIO):
        def recv_into(self, dest):
            return self.readinto(dest[:3])

    payload = b'\x67\x64'
    rtp = (struct.pack('>BBHII', 0xB0, 0xE0, 13, 90_000, 123)
           + b'\xbf\xde\x00\x01\x12\x34\x00\x00' + payload + b'\x00\x02')
    conn = Socket(b'\x03\x00' + struct.pack('<H', len(rtp) + 4) + rtp)
    assert read_rtp(conn) == RTPPacket(96, 13, 90_000, True, payload, b'\x12\x34\x00\x00')


def _frame(payload_type: int, sequence: int, payload: bytes, marker: bool = False) -> bytes:
    rtp = struct.pack('>BBHII', 0x80, payload_type | (0x80 if marker else 0), sequence, 90_000 + sequence, 123) + payload
    return b'\x03\x00' + struct.pack('<H', len(rtp) + 4) + rtp


class _ChunkedSocket(io.BytesIO):
    def recv(self, size):
        return self.read(min(size, 7))

    def recv_into(self, dest):
        return self.readinto(dest[:7])


def test_rtp_reader_resynchronizes_after_recorder_truncates_a_packet():
    # Under backpressure the recorder stops writing a packet partway, then resumes with a much later one.
    good = [_frame(96, 1, b'\x67' * 40), _frame(112, 7, b'\x01' * 20), _frame(96, 2, b'\x41' * 40, marker=True)]
    truncated = _frame(96, 3, b'\x41' * 200)[:70]
    later = [_frame(96, 2003, b'\x65' * 100), _frame(96, 2004, b'\x41' * 100, marker=True), _frame(96, 2005, b'\x41')]
    stream = b''.join(good) + truncated + b''.join(later)

    old = _ChunkedSocket(stream)
    assert [read_rtp(old).sequence for _ in good] == [1, 7, 2]
    corrupt = read_rtp(old)  # the truncated packet, its declared length filled out with the next packet's bytes
    assert (corrupt.sequence, corrupt.payload) == (3, b'\x41' * 54 + b''.join(later)[:146])
    with pytest.raises(HikvisionProtocolError, match='unexpected Hikvision preview frame header'):
        read_rtp(old)

    reader = RTPReader(_ChunkedSocket(stream))
    packets = [reader.read() for _ in range(5)]
    assert [(p.payload_type, p.sequence, p.marker) for p in packets] == [
        (96, 1, False), (112, 7, False), (96, 2, True), (96, 2003, False), (96, 2004, True),
    ]
    assert packets[3].payload == b'\x65' * 100
    assert (reader.resyncs, reader.skipped) == (1, 70)


def test_reassembles_h264_fragmentation_units_into_program_stream():
    mux = ProgramStream()
    assert mux.feed(RTPPacket(96, 65_534, 1_000, False, b'\x67\x64')) is None
    assert mux.feed(RTPPacket(96, 65_535, 1_000, False, b'\x7c\x85\x12\x34')) is None
    packet = mux.feed(RTPPacket(96, 0, 1_000, True, b'\x7c\x45\x56\x78'))
    assert packet.startswith(b'\x00\x00\x01\xba')
    assert b'\x1b\xe0\x00\x00' in packet  # H.264 stream map entry
    assert packet.endswith(b'\x00\x00\x00\x01\x67\x64\x00\x00\x00\x01\x65\x12\x34\x56\x78')


def test_keyframe_carries_the_recorders_clock():
    clock = bytes.fromhex('400e484b01001ac0c23eae1800ffffff')

    def metadata(timestamp):  # as a recorder sends it: header extensions, no payload
        for extension in (
            '0001000c' + clock.hex() + '450a1b91000e75ecffffffff4112484b000102030405060708090a0b0c0d0e0f',
            '00020007420e00006000080006001100ff001734430a0000fe000003000003ff',
        ):
            yield _parse_rtp(struct.pack('>BBHII', 0x90, 112, 0, timestamp, 0) + bytes.fromhex(extension))

    maps = []
    mux = ProgramStream()
    for packet in (
        *metadata(1_000),
        RTPPacket(96, 3, 1_000, True, b'\x67\x64'),
        RTPPacket(96, 4, 4_000, True, b'\x41\x9a'),
        *metadata(7_000),  # its keyframe was lost
        RTPPacket(96, 7, 10_000, True, b'\x41\x9a'),
    ):
        out = mux.feed(packet)
        if out is not None:
            start = out.index(b'\x00\x00\x01\xbc')
            maps.append(out[start:out.index(b'\x00\x00\x01\xe0')])
    plain = bytes.fromhex('000001bc000ee0ff000000041be00000')
    assert maps[0][:-4] == bytes.fromhex('000001bc001ee0ff0010') + clock + bytes.fromhex('00041be00000')
    assert [m[:-4] for m in maps[1:]] == [plain, plain]


def test_drops_incomplete_video_frame_and_detects_hevc():
    mux = ProgramStream()
    assert mux.feed(RTPPacket(98, 1, 1_000, False, b'\x40\x01\x01')) is None
    assert mux.feed(RTPPacket(98, 3, 1_000, True, b'\x02\x01\x06')) is None
    packet = mux.feed(RTPPacket(98, 4, 4_000, True, b'\x42\x01\x01'))
    assert b'\x24\xe0\x00\x00' in packet  # HEVC stream map entry
    assert packet.endswith(b'\x00\x00\x00\x01\x42\x01\x01')


def test_preview_reopens_with_new_shared_login_after_recorder_rejects_old_one(monkeypatch):
    class Session:
        channels = (7, 8)
        expired = False

        def start_preview(self, conn, channel, stream):
            if self.expired:
                raise HikvisionProtocolError('preview rejected')
            return b'IMKH'

    old, current = Session(), Session()
    logins = iter([old, current])
    monkeypatch.setattr(hikvision_client, 'login', lambda *_: next(logins))
    recorder = hikvision_client._RecorderSession('recorder', 8000, 'user', 'password')
    media = []
    preview = hikvision_client._Preview(recorder, 7, 0, media.append)
    other_media = []
    other_preview = hikvision_client._Preview(recorder, 8, 0, other_media.append)

    def receive(preview):
        frame = iter([RTPPacket(96, 1, 90_000, True, b'\x67\x64')])

        class Reader:
            resyncs = skipped = 0

            def __init__(self, _conn):
                pass

            def read(self):
                try:
                    return next(frame)
                except StopIteration:
                    raise EOFError('preview disconnected') from None

        monkeypatch.setattr(hikvision_client, 'RTPReader', Reader)
        with pytest.raises(EOFError):
            preview._receive(object())

    receive(preview)
    old.expired = True
    with pytest.raises(HikvisionProtocolError, match='preview rejected'):
        preview._receive(object())
    assert recorder.current is current

    receive(preview)
    receive(other_preview)
    assert len(media) == 4
    assert media[-1].startswith(b'\x00\x00\x01\xba')
    assert len(other_media) == 2


def test_download_request_matches_sdk_capture():
    # Body of HCNetSDK's GetFileByTime_V40 request for channel 33, 2026-12-01 20:00:00 → 20:01:00, main stream.
    assert _download_request(33, datetime(2026, 12, 1, 20), datetime(2026, 12, 1, 20, 1)).hex(' ', 4) == (
        '00000021 000007ea 0000000c 00000001 00000014 00000000 00000000 '
        '000007ea 0000000c 00000001 00000014 00000001 00000000 00010000 00000000 00000000'
    )


def test_download_yields_header_then_data_until_end_frame(monkeypatch):
    sent = []

    class Conn(io.BytesIO):
        def sendall(self, data):
            sent.append(struct.unpack_from('>I', data, 12)[0])

        def recv_into(self, dest):
            return self.readinto(dest[:5])

    def frame(kind: int, body: bytes) -> bytes:
        return struct.pack('>II', 8 + len(body), kind) + body

    imkh = b'IMKH' + bytes(36)
    reply = struct.pack('>III', 44, 0x29000000, 1) + bytes(32)
    stream = (reply + frame(0x5D, struct.pack('>II', 100, 0x80000000))
              + frame(0x13, struct.pack('>IIII', 100, 0, 0, len(imkh)) + imkh)
              + frame(0x14, b'\x00\x00\x01\xba' + b'a' * 10) + frame(0x14, b'b' * 7) + frame(0x15, b'') + b'unread')
    session = DeviceSession((33,), 1, 2, b'0' * 16, b'\x02' * 6, b'\x01' * 4, 0, 0.0)
    chunks = list(session.download(Conn(stream), 33, datetime(2026, 12, 1, 20), datetime(2026, 12, 1, 20, 1)))
    assert chunks == [imkh, b'\x00\x00\x01\xba' + b'a' * 10, b'b' * 7]
    assert sent == [0x00030102, 0x00030103]


def test_find_request_matches_sdk_capture():
    # Body of HCNetSDK's FindFile_V40 request for channel 33, 2026-11-10 00:00:00 → 2026-12-02 23:59:59.
    assert _find_request(33, datetime(2026, 11, 10), datetime(2026, 12, 2, 23, 59, 59)).hex(' ', 4) == (
        '00000021 000000ff 000000ff 00000000 00000000 00000000 00000000 00000000 00000000 '
        '000007ea 0000000b 0000000a 00000000 00000000 00000000 '
        '000007ea 0000000c 00000002 00000017 0000003b 0000003b '
        '00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 '
        'ff000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000'
    )


def test_find_parses_records_in_recorder_local_time():
    class Conn(io.BytesIO):
        def sendall(self, data):
            pass

        def recv_into(self, dest):
            return self.readinto(dest[:5])

    def record(name: bytes, start: int, end: int, size: int) -> bytes:
        return name.ljust(32, b'\0') + struct.pack('>III', start, end, size) + bytes(36)

    searching = struct.pack('>II', 8, 0x19)
    records = [record(b'ch0001_00000003461000000', 0x6AF840A6, 0x6AF844E9, 1065079704),
               record(b'ch0001_00000003279000000', 0x6AF844E9, 0x6AF8492D, 1063708848)]
    batch = struct.pack('>III', 12 + 80 * len(records), 0x1B, len(records)) + b''.join(records)
    reply = struct.pack('>IIII', 16, 1, 1, 0)
    conn = Conn(reply + searching + batch + struct.pack('>II', 8, 0x1A))
    session = DeviceSession((33,), 1, 2, b'0' * 16, b'\x02' * 6, b'\x01' * 4, 0, 0.0)
    # Same segments as HCNetSDK reported them for this recorder (America/New_York, UTC-5).
    assert list(session.find(conn, 33, datetime(2026, 11, 10), datetime(2026, 12, 2))) == [
        Recording('ch0001_00000003461000000', datetime(2026, 11, 14, 11, 6, 14), datetime(2026, 11, 14, 11, 24, 25), 1065079704),
        Recording('ch0001_00000003279000000', datetime(2026, 11, 14, 11, 24, 25), datetime(2026, 11, 14, 11, 42, 37), 1063708848),
    ]


def test_log_request_matches_sdk_capture():
    # Body of HCNetSDK's FindDVRLog_V30 request for exception entries (major type 2), 2025-01-01 → 2026-12-02 23:59:59.
    assert _log_request(datetime(2025, 1, 1), datetime(2026, 12, 2, 23, 59, 59), 2).hex(' ', 4) == (
        '00000002 0000ffff '
        '000007e9 00000001 00000001 00000000 00000000 00000000 '
        '000007ea 0000000c 00000002 00000017 0000003b 0000003b'
    )
    assert _log_request(datetime(2025, 1, 1), datetime(2026, 12, 2, 23, 59, 59)).hex(' ', 4)[:17] == '0000ffff 0000ffff'


def test_logs_parses_entries_in_recorder_local_time():
    class Conn(io.BytesIO):
        def sendall(self, data):
            pass

        def recv_into(self, dest):
            return self.readinto(dest[:7])

    def entry(t: int, major: int, minor: int, *, user: bytes = b'', ip: int = 0, param: int = 0, channel: int = 0,
              disk: int = 0, info: bytes = b'') -> bytes:
        body = (struct.pack('>4I', 1, t, major, minor) + bytes(16) + user.ljust(16, b'\0') + struct.pack('>I', ip)
                + bytes(20) + struct.pack('>6I', param, channel, disk, 0, 0, len(info)) + info)
        return struct.pack('>II', 8 + len(body), 0x1B) + body

    reply = struct.pack('>IIII', 16, 1, 1, 0)
    conn = Conn(reply
                + entry(0x6AC6820A, 1, 0x03, channel=47)
                + entry(0x6AC6827A, 3, 0x70, user=b'admin', ip=0xCB007107, param=1)
                + entry(0x6ACB94C4, 3, 0x80, user=b'viewer', ip=0xC6336402, info=b'Playback mode: By Time')
                + entry(0x6AA8C344, 2, 0x24, disk=2, info=b'HDD: 2\nError Type: Not Exist')
                + struct.pack('>II', 8, 0x1A))
    session = DeviceSession((33,), 1, 2, b'0' * 16, b'\x02' * 6, b'\x01' * 4, 0, 0.0)
    assert list(session.logs(conn, datetime(2026, 9, 1), datetime(2026, 12, 2))) == [
        LogEntry(datetime(2026, 10, 7, 17, 31, 54), 1, 0x03, '', '', '0.0.0.0', 0, 47, 0, 0, 0, ''),
        LogEntry(datetime(2026, 10, 7, 17, 33, 46), 3, 0x70, '', 'admin', '203.0.113.7', 1, 0, 0, 0, 0, ''),
        LogEntry(datetime(2026, 10, 11, 13, 53, 8), 3, 0x80, '', 'viewer', '198.51.100.2', 0, 0, 0, 0, 0,
                 'Playback mode: By Time'),
        LogEntry(datetime(2026, 9, 15, 4, 2, 12), 2, 0x24, '', '', '0.0.0.0', 0, 0, 2, 0, 0,
                 'HDD: 2\nError Type: Not Exist'),
    ]


def test_logout_and_heartbeat_send_the_sdk_commands():
    # HCNetSDK sends 0x00010100 once when logging out, and 0x00010200 every 120 s on its own connection to keep a
    # session alive; the recorder logs REMOTE_LOGOUT only for the former.
    class Conn(io.BytesIO):
        sent: list[int]

        def sendall(self, data):
            self.sent.append(struct.unpack_from('>I', data, 12)[0])

        def recv_into(self, dest):
            return self.readinto(dest[:16])

    session = DeviceSession((33,), 1, 2, b'0' * 16, b'\x02' * 6, b'\x01' * 4, 0, 0.0)
    conn = Conn(struct.pack('>IIII', 16, 0x70AA7FE6, 1, 0) * 2)
    conn.sent = []
    session.heartbeat(conn)
    session.logout(conn)
    assert [hex(c) for c in conn.sent] == ['0x10200', '0x10100']


def test_heartbeat_reply_carries_the_nonce_for_later_commands():
    # Verified live: after two heartbeats, a command signed with the login nonce is rejected with status 151, and
    # one signed with the latest heartbeat reply's value is accepted.
    class Conn(io.BytesIO):
        def sendall(self, data):
            pass

        def recv_into(self, dest):
            return self.readinto(dest[:16])

    now = time.monotonic()
    session = DeviceSession((33,), 1, 2, b'0' * 16, b'\x02' * 6, b'\x01' * 4, 0, now)
    session.heartbeat(Conn(struct.pack('>IIII', 16, 0x70AA7FE6, 1, 0)))
    rebased = DeviceSession((33,), 1, 0x70AA7FE6, b'0' * 16, b'\x02' * 6, b'\x01' * 4, 0, now)
    assert session._command(0x00111000) == rebased._command(0x00111000)


def test_preview_sends_the_sdk_keepalive_every_5_seconds(monkeypatch):
    # Seen through a tap: HCNetSDK sends 0x00030006 (no body) every 5 s on a live-preview connection, and never a stop
    # command (it just closes the connection). Without it, the recorder closes the preview after ~30 s.
    now = [0.0]  # each frame read takes 1 s
    monkeypatch.setattr(hikvision_client.time, 'monotonic', lambda: now[0])

    class Session(DeviceSession):
        def start_preview(self, conn, channel, stream):
            return b'IMKH'

    class Conn:
        def __init__(self):
            self.sent = []

        def sendall(self, data):
            self.sent.append(data)

    session = Session((7,), 1, 2, b'0' * 16, b'\x02' * 6, b'\x01' * 4, 0, 0.0)
    monkeypatch.setattr(hikvision_client, 'login', lambda *_: session)
    recorder = hikvision_client._RecorderSession('recorder', 8000, 'user', 'password')
    preview = hikvision_client._Preview(recorder, 7, 1, lambda _: None)
    frames = iter([RTPPacket(96, n, 90_000 + n, True, b'\x67\x64') for n in range(12)])

    class Reader:
        resyncs = skipped = 0

        def __init__(self, _conn):
            pass

        def read(self):
            now[0] += 1
            try:
                return next(frames)
            except StopIteration:
                raise EOFError('preview disconnected') from None

    monkeypatch.setattr(hikvision_client, 'RTPReader', Reader)
    conn = Conn()
    with pytest.raises(EOFError):
        preview._receive(conn)
    # 12 frames, 1 s apart: keepalives at 5 s and 10 s.
    assert [(len(d), hex(struct.unpack_from('>I', d, 12)[0])) for d in conn.sent] == [(32, '0x30006')] * 2
