# facial-auth-security

## Signed events (HMAC)

Components send security events to the monitor over UDP (127.0.0.1:5005). Every
event is signed with HMAC-SHA256 (`webcam-project/event_signing.py`) and carries
a random `nonce` and a `sent_at` timestamp. The monitor verifies each packet
before trusting it.

**What it protects**
- Integrity: changing any field invalidates the HMAC.
- Authenticity: only holders of the shared key can create a valid event, so
  forged events are rejected.
- Replay: a captured packet resent later is rejected (nonce already seen, or
  `sent_at` older than 30 seconds).

Rejected packets are not processed as authentication events. They are written to
`logs/suspicious_events.jsonl` with rule `forged_event`, `replayed_event` or
`malformed_event`, and the incident responder raises a high-severity alert for
them (it never locks an account, because the claimed user is untrusted).

**What it does not protect**
- Confidentiality: events are still plain JSON, so anyone can read them in
  Wireshark. Signing proves who sent them, it does not hide them.
- Anyone who can read the key file can sign events.

**Key location**: `webcam-project/event_key.bin` (32 random bytes, created
automatically on first use, listed in `.gitignore`, never commit it). Set the
`FACEAUTH_EVENT_KEY_FILE` environment variable to use a different file.

**Demo** (start `security_monitor.py` first):

```
python forge_event.py --mode forge            # unsigned fake "Len authenticated"
python forge_event.py --mode bad-signature    # made-up hmac
python forge_event.py --mode replay --capture # valid event, then the same bytes again
python forge_event.py --mode replay --file saved_packet.bin   # raw packet saved from Wireshark
```
