# Hikvision private protocol: legacy login, playback, search, drop recovery

Learned against two 2018 Hikvision-OEM NVRs (16- and 8-channel) by watching HCNetSDK 6.1.11.40 through a recording TCP forwarder, plus a fake recorder that answers only the login handshake. Every format below was checked against the SDK: proofs recomputed offline, download bytes identical to the SDK's saved file, and search results identical record for record.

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

## Logout

Logout is command `0x00010200` with no body. The reply carries status 1.

## Live preview drops

When the link can't keep up, the recorder abandons a packet partway through and resumes with a much later one, about 1,600–2,100 RTP packets on. The abandoned packet's declared length then runs into the next packet, so a strict reader fails on the following header. `RTPReader` returns a packet only once the next frame header lines up. Otherwise it discards the packet and resumes at the first offset where two valid frames chain. On real captures it recovered at exactly the drops found by offline analysis.
