"""Authenticated Hikvision private TCP login and preview framing."""

import hashlib
import hmac
import secrets
import socket
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from tlslite.utils.keyfactory import generateRSAKey
from tlslite.utils.rijndael import Rijndael

_TIMEOUT = 12
_UINT32_MASK = (1 << 32) - 1
_LOGIN = 0x00010000
_LOGIN_VERSION = 0x05013D4B
_PREVIEW = 0x00030000
# HCNetSDK sends this, with no body, every 5 s on each live-preview connection; the recorder closes a preview it hasn't
# heard from for ~30 s. The SDK has no stop command: it closes the connection.
_PREVIEW_KEEPALIVE = 0x00030006
_LOGOUT = 0x00010100
_HEARTBEAT = 0x00010200
HEARTBEAT_SECONDS = 120
_DOWNLOAD_BY_TIME = 0x00030102
_DOWNLOAD_START = 0x00030103
_DOWNLOAD_KEEPALIVE = 0x00030109
_KEEPALIVE_SECONDS = 5
_FRAME_FILE_HEADER = 0x13
_FRAME_DATA = 0x14
_FRAME_END = 0x15
_FIND_FILES = 0x00111040
_FIND_SEARCHING = 0x19
_FIND_END = 0x1A
_FIND_RECORDS = 0x1B
_FIND_RECORD_SIZE = 80
_FIND_LOGS = 0x00111000
_LOG_ANY = 0xFFFF
_LOG_HEADER = struct.Struct('>4I16s16s4s20s6I')
_EPOCH = datetime(1970, 1, 1)


@dataclass(frozen=True)
class Recording:
    """One recorded segment. Times are the recorder's local wall clock."""
    name: str
    start: datetime
    end: datetime
    size: int


@dataclass(frozen=True)
class LogEntry:
    """One recorder log entry, as HCNetSDK's NET_DVR_LOG_V30 reports it. `time` is the recorder's local wall clock.

    `major` is 1 alarm, 2 exception, 3 operation or 4 information; `minor` codes are per major type.
    `remote` is the client's IPv4 address, `0.0.0.0` when there is none.
    """
    time: datetime
    major: int
    minor: int
    panel_user: str
    net_user: str
    remote: str
    param: int
    channel: int
    disk: int
    alarm_in: int
    alarm_out: int
    info: str


class HikvisionProtocolError(RuntimeError):
    """The recorder rejected a request or returned an unsupported response."""


def enumerate_channels(chan_num, start_chan, ip_chan_num, start_dchan, high_dchan_num=0):
    analog = list(range(start_chan, start_chan + chan_num)) if chan_num else []
    ip_count = ip_chan_num + (high_dchan_num << 8)
    ip = list(range(start_dchan, start_dchan + ip_count)) if ip_count and start_dchan else []
    return analog + ip


def read_exact(conn: socket.socket, size: int) -> bytes:
    data = bytearray(size)
    received = 0
    while received < size:
        count = conn.recv_into(memoryview(data)[received:])
        if not count:
            raise EOFError("Hikvision connection closed")
        received += count
    return bytes(data)


def _read_reply(conn: socket.socket, *, max_size=4096) -> bytes:
    header = read_exact(conn, 4)
    size, = struct.unpack('>I', header)
    if not 12 <= size <= max_size:
        raise HikvisionProtocolError(f"invalid Hikvision reply length {size}")
    return header + read_exact(conn, size - len(header))


def _public_key_der(key) -> bytes:
    # The recorder expects PKCS#1 RSAPublicKey, i.e. a DER SEQUENCE of n and e.
    # For a 1024-bit modulus, the sign octet takes the integer above 127 bytes.
    modulus = b'\x02\x81\x81\x00' + key.n.to_bytes(128, 'big')
    exponent = key.e.to_bytes((key.e.bit_length() + 7) // 8, 'big')
    body = modulus + b'\x02' + bytes([len(exponent)]) + exponent
    return b'\x30\x81' + bytes([len(body)]) + body


def _login_request(ip: bytes, client_id: bytes, body: bytes) -> bytes:
    return (struct.pack('>6I', 36 + len(body), 0x5A000000, 0, _LOGIN, _LOGIN_VERSION, 0x00000101)
            + ip + client_id + b'\xef\x00' + body)


def _login_proof(username: bytes, password: bytes, challenge: bytes, salt: bytes | None) -> bytes:
    """Salted challenges (208-byte reply) prove SHA-256(username + salt + password); unsalted ones (144-byte
    reply, older firmware) prove the password itself."""
    secret = password if salt is None else hashlib.sha256(username + salt + password).hexdigest().encode('ascii')
    return (hmac.digest(challenge, username, 'md5') + bytes(16)
            + hmac.digest(challenge, secret, 'md5'))


def _command_checksum(user_id: int, nonce: int, command: int, client_id: bytes,
                      key: bytes, clock: int) -> int:
    client_bits = sum(byte & (user_id >> (5 * index)) for index, byte in enumerate(client_id))
    value = (client_bits + 2 * command + nonce) & _UINT32_MASK
    # The private protocol uses four Rijndael rounds for this command checksum.
    cipher = Rijndael(key)
    cipher.Ke = cipher.Ke[:5]
    a, b, c, d = struct.unpack('<4I', cipher.encrypt(struct.pack('<I', value) + bytes(12)))
    return ((a ^ b ^ c ^ d) + clock) & _UINT32_MASK


@dataclass
class DeviceSession:
    channels: tuple[int, ...]
    _user_id: int = field(repr=False)
    _nonce: int = field(repr=False)
    _key: bytes = field(repr=False)
    _client_id: bytes = field(repr=False)
    _ip: bytes = field(repr=False)
    _clock: int = field(repr=False)
    _logged_in_at: float = field(repr=False)

    def _command(self, command: int, body: bytes = b'') -> bytes:
        clock = self._clock + int(time.monotonic() - self._logged_in_at)
        checksum = _command_checksum(self._user_id, self._nonce, command, self._client_id,
                                     self._key, clock)
        return (struct.pack('>4I', 32 + len(body), 0x63000000, checksum, command)
                + self._ip + struct.pack('>I', self._user_id) + self._client_id + bytes(2) + body)

    def start_preview(self, conn: socket.socket, channel: int, stream: int) -> bytes:
        # Mode 0x0401 requests the recorder's private TCP-framed preview packets.
        conn.sendall(self._command(_PREVIEW, struct.pack('>3I', channel, stream, 0x0401)))
        reply = _read_reply(conn)
        if len(reply) < 20 or reply[8:12] != b'\x00\x00\x00\x01':
            status = int.from_bytes(reply[8:12], 'big')
            raise HikvisionProtocolError(f"preview rejected with status {status}")
        header_size, = struct.unpack_from('>I', reply, 16)
        if len(reply) < 20 + header_size:
            raise HikvisionProtocolError("truncated Hikvision preview header")
        return reply[20:20 + header_size]

    def preview_keepalive(self, conn: socket.socket) -> None:
        conn.sendall(self._command(_PREVIEW_KEEPALIVE))

    def download(self, conn: socket.socket, channel: int, start: datetime, end: datetime) -> Iterator[bytes]:
        """Yield the main-stream recording for [start, end) (recorder local time): the `IMKH` header, then MPEG-PS.

        Unlike live preview, the recorder paces a download to the connection, so nothing is dropped; a slow link
        only makes it take longer. Frames are `size, type` (big-endian) + payload: 0x13 carries the file header,
        0x14 data, 0x15 ends the file. The client sends a keepalive every 5 s.
        """
        conn.sendall(self._command(_DOWNLOAD_BY_TIME, _download_request(channel, start, end)))
        reply = _read_reply(conn)
        if reply[8:12] != b'\x00\x00\x00\x01':
            raise HikvisionProtocolError(f"download rejected with status {int.from_bytes(reply[8:12], 'big')}")
        conn.sendall(self._command(_DOWNLOAD_START, bytes(4)))
        keepalive = time.monotonic() + _KEEPALIVE_SECONDS
        while True:
            size, kind = struct.unpack('>II', read_exact(conn, 8))
            if size < 8:
                raise HikvisionProtocolError(f"invalid Hikvision download frame size {size}")
            body = read_exact(conn, size - 8)
            if kind == _FRAME_FILE_HEADER:
                header_size, = struct.unpack_from('>I', body, 12)
                yield body[16:16 + header_size]
            elif kind == _FRAME_DATA:
                yield body
            elif kind == _FRAME_END:
                return
            if time.monotonic() >= keepalive:
                conn.sendall(self._command(_DOWNLOAD_KEEPALIVE, bytes(4)))
                keepalive += _KEEPALIVE_SECONDS

    def find(self, conn: socket.socket, channel: int, start: datetime, end: datetime) -> Iterator[Recording]:
        """Yield the main-stream segments overlapping [start, end] (recorder local time), oldest first.

        Reply frames are `size, type` (big-endian): 0x19 while searching, 0x1B with a count and 80-byte records
        (32-byte name, start, end, size), 0x1A at the end. Record times are seconds since 1970 on the recorder's
        local clock, not UTC.
        """
        conn.sendall(self._command(_FIND_FILES, _find_request(channel, start, end)))
        for body in _search_results(conn, "recording search"):
            count, = struct.unpack_from('>I', body)
            for i in range(count):
                record = body[4 + i * _FIND_RECORD_SIZE:4 + (i + 1) * _FIND_RECORD_SIZE]
                first, last, length = struct.unpack_from('>III', record, 32)
                yield Recording(record[:32].rstrip(b'\0').decode('ascii'), _EPOCH + timedelta(seconds=first),
                                _EPOCH + timedelta(seconds=last), length)

    def logs(self, conn: socket.socket, start: datetime, end: datetime, major: int | None = None) -> Iterator[LogEntry]:
        """Yield log entries between start and end (recorder local time), optionally of one major type.

        Replies are framed like `find`, with one entry per 0x1B frame: a 96-byte header (count 1, time, major, minor,
        panel user, network user, IPv4 address, 20 reserved bytes, parameter type, channel, disk, alarm input,
        alarm output, info length), then the info text. The recorder returns at most a fixed number of entries per
        search (2,000 on the units seen), in storage order: older stretches of its log can follow newer ones, so a
        capped result can't be paged by time. Callers wanting a full window should split it until each part comes
        back under the cap.
        """
        conn.sendall(self._command(_FIND_LOGS, _log_request(start, end, major)))
        for body in _search_results(conn, "log search"):
            yield _log_entry(body)

    def heartbeat(self, conn: socket.socket) -> None:
        """Keep the session alive, and adopt the nonce the reply carries for later commands.

        HCNetSDK sends this every HEARTBEAT_SECONDS on its own connection. Other commands don't count: without
        heartbeats a session expires within about 5 minutes, however busy (status 30). The recorder accepts the
        current nonce and, until the next heartbeat, the previous one; a command signed with an older nonce is rejected
        with status 151. Commands on other threads may keep using the previous nonce meanwhile.
        """
        self._nonce, = struct.unpack_from('>I', self._simple(conn, _HEARTBEAT, "heartbeat"), 4)

    def logout(self, conn: socket.socket) -> None:
        self._simple(conn, _LOGOUT, "logout")

    def _simple(self, conn: socket.socket, command: int, what: str) -> bytes:
        conn.sendall(self._command(command))
        reply = _read_reply(conn)
        if reply[8:12] != b'\x00\x00\x00\x01':
            raise HikvisionProtocolError(f"{what} rejected with status {int.from_bytes(reply[8:12], 'big')}")
        return reply


def _search_results(conn: socket.socket, what: str) -> Iterator[bytes]:
    """Check a search's status reply, then yield each result frame's body until the end frame."""
    reply = _read_reply(conn)
    if reply[8:12] != b'\x00\x00\x00\x01':
        raise HikvisionProtocolError(f"{what} rejected with status {int.from_bytes(reply[8:12], 'big')}")
    while True:
        size, kind = struct.unpack('>II', read_exact(conn, 8))
        if size < 8:
            raise HikvisionProtocolError(f"invalid Hikvision {what} frame size {size}")
        body = read_exact(conn, size - 8)
        if kind == _FIND_END:
            return
        if kind == _FIND_RECORDS:
            yield body


def _log_entry(body: bytes) -> LogEntry:
    (count, t, major, minor, panel_user, net_user, ip, _, param, channel, disk, alarm_in, alarm_out,
     info_len) = _LOG_HEADER.unpack_from(body)
    if count != 1 or len(body) != _LOG_HEADER.size + info_len:
        raise HikvisionProtocolError(f"unexpected log frame: count {count}, {len(body)} bytes, info length {info_len}")
    return LogEntry(_EPOCH + timedelta(seconds=t), major, minor, _text(panel_user), _text(net_user),
                    '.'.join(map(str, ip)), param, channel, disk, alarm_in, alarm_out,
                    body[_LOG_HEADER.size:].decode('latin-1'))


def _text(field: bytes) -> str:
    return field.split(b'\0', 1)[0].decode('latin-1')


def _time_fields(t: datetime) -> bytes:
    return struct.pack('>6I', t.year, t.month, t.day, t.hour, t.minute, t.second)


def _download_request(channel: int, start: datetime, end: datetime) -> bytes:
    # The trailing flags are as HCNetSDK 6.1.11.40 sends them for a main-stream NET_DVR_GetFileByTime_V40.
    return struct.pack('>I', channel) + _time_fields(start) + _time_fields(end) + b'\x00\x01\x00\x00' + bytes(8)


def _find_request(channel: int, start: datetime, end: datetime) -> bytes:
    # As HCNetSDK 6.1.11.40 sends NET_DVR_FindFile_V40 for all file types, locked or not, any stream type.
    return (struct.pack('>3I', channel, 0xFF, 0xFF) + bytes(24) + _time_fields(start) + _time_fields(end)
            + bytes(32) + b'\xff\x00\x00\x00' + bytes(28))


def _log_request(start: datetime, end: datetime, major: int | None = None) -> bytes:
    # As HCNetSDK 6.1.11.40 sends NET_DVR_FindDVRLog_V30 by time (mode 2) or by major type and time (mode 3), all
    # minor types. Modes 0 and 1 send the same request with 1970-01-01 → 2150-01-01.
    return struct.pack('>2I', _LOG_ANY if major is None else major, _LOG_ANY) + _time_fields(start) + _time_fields(end)


def connect(host: str, port: int) -> socket.socket:
    return socket.create_connection((host, port), timeout=_TIMEOUT)


def login(host: str, port: int, username: str, password: str) -> DeviceSession:
    username_bytes = username.encode('utf-8')
    if not 1 <= len(username_bytes) <= 32 or '\x00' in username or '\x00' in password:
        raise ValueError("Hikvision authentication requires a username of 1–32 UTF-8 bytes and NUL-free credentials")
    key = generateRSAKey(1024, implementations=('python',))
    client_id = bytes([0x02]) + secrets.token_bytes(5)
    with connect(host, port) as conn:
        try:
            ip = socket.inet_pton(socket.AF_INET, conn.getsockname()[0])[::-1]
        except OSError as error:
            raise HikvisionProtocolError("legacy Hikvision private login requires an IPv4 connection") from error
        conn.sendall(_login_request(ip, client_id, username_bytes.ljust(48, b'\0') + _public_key_der(key)))
        reply = _read_reply(conn)
        if (len(reply), reply[8:12]) == (208, b'\x01\x00\x00\x63'):
            salt = reply[144:208]
        elif (len(reply), reply[8:12]) == (144, b'\x00\x00\x00\x63'):
            salt = None
        else:
            status = int.from_bytes(reply[8:12], 'big')
            raise HikvisionProtocolError(f"unsupported Hikvision login challenge (status {status}, {len(reply)} bytes)")
        clock, = struct.unpack_from('>I', reply, 4)
        clock_time = time.monotonic()
        challenge = key.decrypt(reply[16:144])
        if challenge is None or len(challenge.rstrip(b'\0')) != 32:
            raise HikvisionProtocolError("invalid Hikvision RSA login challenge")
        challenge = bytes(challenge).rstrip(b'\0')
        proof = _login_proof(username_bytes, password.encode('utf-8'), challenge, salt)
        conn.sendall(_login_request(ip, client_id, proof))
        reply = _read_reply(conn)
        if len(reply) < 87 or reply[8:12] != b'\x00\x00\x00\x01':
            status = int.from_bytes(reply[8:12], 'big')
            raise HikvisionProtocolError(f"Hikvision login rejected with status {status}")
        nonce, = struct.unpack_from('>I', reply, 4)
        user_id, = struct.unpack_from('>I', reply, 16)
        channels = enumerate_channels(reply[69], reply[70], reply[76], reply[86])
        return DeviceSession(tuple(channels), user_id, nonce, challenge[:16], client_id, ip, clock, clock_time)
