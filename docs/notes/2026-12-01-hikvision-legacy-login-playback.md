# Hikvision private protocol: legacy login, playback, search, logs, heartbeat, drop recovery

Learned against two 2018 Hikvision-OEM NVRs (16- and 8-channel) by watching HCNetSDK 6.1.11.40 through a recording TCP forwarder, plus a fake recorder that answers only the login handshake. Every format below was checked against the SDK: proofs recomputed offline, download bytes identical to the SDK's saved file, and search and log results identical record for record.

## Unsalted login (older firmware)

The challenge reply comes in one of two layouts:
- **Salted:** 208 bytes, status `0x01000063`, ending in a 64-byte salt.
- **Unsalted:** 144 bytes, status `0x00000063`, with no salt.

In both, bytes 16–144 are the RSA-encrypted 32-byte challenge. The proof is

```
HMAC-MD5(challenge, username) + 16 zero bytes + HMAC-MD5(challenge, secret)
```

where `secret` is `sha256hex(username + salt + password)` for salted replies and the plain password for unsalted ones.

To learn the unsalted form without risking a lockout on a real account, a fake recorder sent the SDK a challenge of our choosing, encrypted to its one-time key, and recorded the SDK's proof computed from test credentials. The same harness reproduced the known salted formula first.

## Download by time

The download runs on a new connection, using the session from login. All values are big-endian.
- **Request:** command `0x00030102`. The body is the channel, the start and stop times (each as six `u32`: year, month, day, hour, minute, second, in recorder local time), `00 01 00 00`, and 8 zero bytes.
- **Reply:** a status reply arrives first, before any data.
- **Start and keepalive:** the client then sends `0x00030103` with 4 zero bytes, and `0x00030109` with 4 zero bytes every 5 s.
- **Data:** the recorder sends frames of the form `u32 size, u32 type, payload`:
  - `0x5d` gives the total size.
  - `0x13` carries the file header: 16 bytes whose last `u32` is the header length, then the 40-byte `IMKH` header.
  - `0x14` carries data, 20,472 bytes at a time.
  - `0x15` ends the file.

The `IMKH` header followed by the `0x14` payloads is exactly the file that `NET_DVR_GetFileByTime_V40` saves, an MPEG-PS that `ffmpeg -f mpeg` reads.

Downloads are paced by TCP, so a slow link makes them slower but drops nothing, unlike live preview.
- **One connection:** about 4.5 Mbps over a 26 ms path, consistent with a small send window on the recorder.
- **Parallel:** time ranges fetched in parallel on separate connections scale until the uplink saturates.
- **Short windows:** a window shorter than the camera's keyframe interval can return no data.

## Recording search

- **Request:** command `0x00111040` with a 148-byte body. It holds the channel, `0xff` for any file type, `0xff` for locked or unlocked, 24 zero bytes, the start and stop times (six `u32` each), 32 zero bytes, `ff 00 00 00` for any stream type, and 28 zero bytes.
- **Reply:** a status reply, then frames:
  - `0x19` means the search is still running.
  - `0x1b` carries a `u32` count followed by 80-byte records. Each record has a 32-byte NUL-padded name, then `u32` start, `u32` end and `u32` size, then 36 bytes of flags.
  - `0x1a` ends the results.
- **Record times** are seconds since 1970 *on the recorder's local wall clock*, not UTC.

## Log search

- **Request:** command `0x00111000` with a 56-byte body: the major type (`0xffff` for all), the minor type (`0xffff` for all), then the start and stop times (six `u32` each). HCNetSDK sends the same request for every `FindDVRLog_V30` mode; modes without a time filter use 1970-01-01 → 2150-01-01.
- **Reply:** a status reply, then one `0x1b` frame per entry and `0x1a` at the end. Each entry is a 96-byte header followed by the info text:
  - `u32` 1, then `u32` time (seconds since 1970 on the recorder's local wall clock), major type and minor type;
  - 16-byte panel user and 16-byte network user, NUL-padded;
  - the client's IPv4 address as 4 bytes, then 20 zero bytes;
  - `u32` parameter type, channel, disk, alarm input, alarm output and info length.
- **Cap and order:** the recorder returns at most 2,000 entries per search, in storage order. That is oldest first within a stretch of its log, but an older stretch can come after a newer one: a capped search over 5 weeks returned 1,961 entries from mid-September, then 39 from early October, and nothing in between. So a capped result can't be paged forward by time. Split the window until each part comes back under the cap.

Checked against the SDK on about 79,000 entries from both recorders (alarm, exception and operation types), and live on a window that needed splitting.

## Heartbeat and logout

Both are bodiless commands whose reply carries status 1:
- **Heartbeat:** `0x00010200`. HCNetSDK sends it every 120 s, each on a new connection, starting two minutes after login.
  - **New nonce:** the reply's bytes 4–8 are the session's new nonce, the value the command checksum mixes in (the login's second reply supplies the first). In the SDK's captures, checksums of a repeated command rise by one per second, the checksum's clock term, and jump at each heartbeat.
  - **Acceptance:** the recorder accepts the current nonce and, until the next heartbeat, the previous one. Verified live: after two heartbeats, a search signed with the login nonce was rejected with status 151, and one signed with the second heartbeat's nonce was accepted.
  - **Expiry:** other commands don't keep a session alive. Without heartbeats, a continuous run of log searches failed with status 30 after about 5 minutes.
- **Logout:** `0x00010100`, sent once. The recorder logs a `REMOTE_LOGOUT` for it; an expired session gets none.

## Live preview drops

When the link can't keep up, the recorder abandons a packet partway through and resumes with a much later one, about 1,600–2,100 RTP packets on. The abandoned packet's declared length then runs into the next packet, so a strict reader fails on the following header. `RTPReader` returns a packet only once the next frame header lines up. Otherwise it discards the packet and resumes at the first offset where two valid frames chain. On real captures it recovered at exactly the drops found by offline analysis.

## Live preview keepalive (2026-12-03)

A preview connection from this client dropped about 31 s after it started, every time, on both recorders: an `EOFError` and a reconnect, with ~5 s lost each time. Through the tap, a 70-second HCNetSDK preview (`NET_DVR_RealPlay_V40`, sub stream, private TCP) showed:
- **Keepalive:** after the 44-byte `0x00030000` start, the SDK sent `0x00030006` with no body (32 bytes) every 5.0 s on the same connection, and nothing else. The recorder doesn't answer it.
- **Stop:** when the preview stopped, the SDK sent no command; it just closed the connection.

This module had named `0x00030006` "stop preview". It's now `DeviceSession.preview_keepalive`, and `_Preview` sends it every 5 s. With it, previews stayed up continuously, and 10-minute segments decoded with no errors.
