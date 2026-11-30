# Webcam project

## Layout

- `models/`: YuNet face detector and SFace face recognizer ONNX models.
- `faces/`: enrolled face feature arrays (`*_face.npy`).
- Python scripts stay in this directory; paths are resolved relative to the script, so the project can be launched from any working directory.

## Which script to use

- `main_gui_account.py` is the primary app, with login, accounts, enrollment, recognition, passive liveness checks, and optional UDP event logging.
- `main_gui.py` is the standalone version with the same recognition and liveness checks.
- `enroll_face.py` is a small standalone enrollment demo. Its enrollment flow overlaps with the GUI.
- `face_recognition.py` is a standalone recognition window with manual UDP event logging. It overlaps with the GUI's recognition mode.
- `face_detection.py` is a separate detection-only demo that emits a face-present event; it does not identify people.
- `webcam_test.py` only checks that the webcam opens and displays frames. Keep it as a camera troubleshooting utility; it does not use either model.

The repository history uses generic upload commits and does not reliably establish which script is oldest. For normal use, start `main_gui.py`; keep the other scripts when you want their narrower standalone behavior.

## Run

Start the account GUI and UDP security monitor together from this directory:

```powershell
python main.py
```

Both GUIs also start the security monitor automatically if it is not already running, so running `main_gui_account.py` or `main_gui.py` directly still records attempts.

Use `python main.py --simple` to start `main_gui.py` instead. Both GUIs read enrollments from `faces/` and load YuNet, SFace, and MiniFASNetV2 ONNX models from `models/`.

In `main_gui.py`, register someone by typing a name under **Register a new face**, clicking **Start camera**, then **Save face**. Click **Start scan** to verify; the banner shows *Access granted*, *Not recognized*, or *Spoof detected*. The collapsible **Network log** under the video has **Log attempt** and auto-log.

To enroll from the command line instead: `python enroll_face.py <Name>` (saves `faces/<Name>_face.npy`, asks before overwriting; press S to save, Q to quit).

Recognition uses cosine similarity with a threshold of 0.363 (the OpenCV SFace reference value).

## Security monitor

The launcher starts the UDP monitor before the GUI and stops it when the GUI exits. To run the monitor alone, use:

```powershell
py security_monitor.py
```

## Incident responder

`incident_responder.py` watches `logs/suspicious_events.jsonl` (written by the security monitor) and reacts to each new alert exactly once. `main.py` starts it next to the monitor; running a GUI directly starts it together with the monitor it launches. A single-instance guard (localhost TCP port 5006) prevents duplicates.

Rules (constants at the top of the script):

- `suspected_spoof` for a non-admin user: lock the account (severity high).
- `repeated_failed_authentication` for a non-admin user: lock the account (severity medium).
- Admin accounts and unknown users: alert only, never locked. Already-locked users: alert only.

For every alert it appends a line to `logs/alerts.jsonl`, prints `[ALERT][HIGH] ...`, shows a Windows popup, and (when it locks) sends an `account_locked` UDP event to 127.0.0.1:5005. Locking sets `locked`, `locked_reason` and `locked_at` in `accounts.json` (atomic write, file re-read first). A locked user cannot sign in with a password or Face ID; the account screen shows "Account locked: <reason>. Contact an administrator."

To unlock: sign in as an administrator and use **Unlock Account** on the dashboard (this also resets the Face ID failure count).

The read position is stored in `logs/responder_state.json`. On the first run it starts at the end of the file, so old alerts are ignored.

```powershell
python incident_responder.py            # watch mode (poll every second)
python incident_responder.py --once     # process pending alerts and exit
python incident_responder.py --replay   # process the whole file from the start
python incident_responder.py --no-popup # no Windows popups (also: --no-udp)
```

Test options: `--accounts <path>`, `--logs-dir <dir>`, `--lock-port 0` (disable the single-instance guard).

## Passive liveness model

```powershell
`models/MiniFASNetV2.onnx` is an independently trained MiniFASNetV2-SE binary Real/Spoof model from [facenox/face-antispoof-onnx](https://github.com/facenox/face-antispoof-onnx), pinned from its `98.20` model artifact. Its Apache-2.0 license is included as `models/MiniFASNetV2-LICENSE.txt`. The model expects a square 1.5x-expanded YuNet crop, RGB letterboxed to 128x128 and normalized to `[0, 1]`; `liveness.py` owns this preprocessing. The reported `liveness_score` is confidence in the predicted class (live or spoof), not always a live probability.

### Spoof decision, threshold and multi-frame logic

The raw model output is a bare argmax and flagged real faces as spoof, so decisions are made as follows (constants at the top of `liveness.py`):

- `SPOOF_THRESHOLD = 0.585`: a frame is only "spoof" when P(spoof) >= 0.585. Raise it for fewer false spoofs, lower it for stricter checks.
- `SPOOF_FRAMES = 5`: an attempt is only judged spoof when the mean P(spoof) over the last 5 decided frames is >= `SPOOF_THRESHOLD` (`decide_liveness`). The account GUI applies this over its `SAMPLE_COUNT` login samples in `evaluate_samples`; `main_gui.py` applies it to a rolling per-face window. A single spoof-looking frame no longer triggers a `spoof` result (and so no `suspected_spoof` lockout).
- `MAX_PADDING_FRACTION = 0.10`: if more than 10% of the 1.5x expanded crop falls outside the frame (face too close to an edge, so the crop is filled with mirrored padding the model can mistake for an artifact), the frame is "undecided" and not judged. The login flow skips it and shows "Move your face into the centre of the frame."

Events keep `liveness`, `liveness_pass`, `liveness_score` and `result`, and add `live_probability` (raw P(live), `null` for undecided frames).

This is the project's initial frame-by-frame experimental liveness check; test it with the target webcam against live faces, phone photos, printed photos, and video replays before relying on it for security decisions.

The monitor writes authentication events, suspicious activity, and rebuilt statistics to `logs/`. It is the only project script that listens on UDP port `5005`; the GUI only sends events.
