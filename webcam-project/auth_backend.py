"""Account storage, face inference and audit events for the account GUI."""
import hashlib
import hmac
import json
import logging
import math
import os
import re
import socket
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

import cv2
import numpy as np

from liveness import LIVE, SPOOF, UNDECIDED, decide_liveness
from security_monitor import UDP_ADDRESS
from event_signing import sign_event

BASE = Path(__file__).resolve().parent
MODELS = BASE / "models"
FACES = BASE / "faces"
# FACEAUTH_ACCOUNTS overrides the accounts file (used by tests).
ACCOUNTS_PATH = Path(os.environ.get("FACEAUTH_ACCOUNTS") or BASE / "accounts.json")
THRESHOLD = 0.30
SAMPLE_COUNT = 7
MAX_FACE_FAILURES = 3
LOCK_FIELDS = ("locked", "locked_reason", "locked_at")
LOGGER = logging.getLogger(__name__)


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 300000)
    return {"salt": salt.hex(), "hash": derived.hex()}


def verify_password(password, record):
    try:
        actual = hash_password(password, bytes.fromhex(record["salt"]))["hash"]
        return hmac.compare_digest(actual, record["hash"])
    except (KeyError, ValueError, TypeError):
        return False


def face_key(name):
    return re.sub(r"[ -]+", "_", name).strip("_").casefold()


def evaluate_samples(samples):
    """Choose one real sample that represents the majority decision.

    A single spoof frame is not enough: unless the mean P(spoof) over the last
    SPOOF_FRAMES samples reaches SPOOF_THRESHOLD, spoof frames are re-judged on
    recognition alone (see liveness.decide_liveness).
    """
    if decide_liveness([s.get("live_probability") for s in samples]) != SPOOF:
        samples = [_without_spoof(s) for s in samples]
    passed = [sample for sample in samples if sample["result"] == "recognized"]
    if len(passed) > len(samples) // 2:
        candidates = passed
    else:
        failed = [sample for sample in samples if sample["result"] != "recognized"]
        result = Counter(sample["result"] for sample in failed).most_common(1)[0][0]
        candidates = [sample for sample in failed if sample["result"] == result]
    candidates = sorted(candidates, key=lambda sample: (
        sample["similarity"] if sample["similarity"] is not None else -2
    ))
    return candidates[len(candidates) // 2]


def _without_spoof(sample):
    """Return a spoof-flagged frame re-judged on recognition alone (attempt looks live)."""
    if sample["result"] != "spoof":
        return sample
    return {**sample, "result": sample["identity_result"], "liveness": LIVE,
            "liveness_pass": True, "liveness_score": sample["live_probability"]}


class AuthBackend:
    def __init__(self):
        self.accounts = self.load_accounts()
        self.detector = None
        self.recognizer = None
        self.liveness_detector = None
        self.liveness_initialized = False
        self.enrolled = {}
        self.load_faces()
        self.migrate_faces()
        self.session_id = str(uuid.uuid4())
        self.attempt_id = 0
        self.sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def load_accounts(self):
        if ACCOUNTS_PATH.exists():
            with ACCOUNTS_PATH.open(encoding="utf-8") as source:
                accounts = json.load(source)
            if not isinstance(accounts, dict) or any(
                not isinstance(record, dict) for record in accounts.values()
            ):
                raise ValueError("accounts.json is invalid")
            return accounts
        accounts = {"root": {"role": "admin", **hash_password("toor"), "change_required": True}}
        self.save_accounts(accounts)
        return accounts

    def refresh_accounts(self):
        """Reload accounts.json so changes by other processes (the incident
        responder's locks) take effect; keep the cached copy if it is unreadable."""
        try:
            self.accounts = self.load_accounts()
        except (OSError, ValueError):
            pass

    def save_accounts(self, accounts, preserve_locks=True):
        if preserve_locks:
            # Never let a stale in-memory copy erase a lock written by another process.
            try:
                with ACCOUNTS_PATH.open(encoding="utf-8") as source:
                    on_disk = json.load(source)
            except (OSError, ValueError):
                on_disk = {}
            if isinstance(on_disk, dict):
                accounts = dict(accounts)
                for name, record in accounts.items():
                    disk = on_disk.get(name)
                    if (isinstance(disk, dict) and disk.get("locked")
                            and not record.get("locked")):
                        accounts[name] = {**record, **{key: disk[key] for key in LOCK_FIELDS
                                                       if key in disk}}
        tmp = ACCOUNTS_PATH.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as output:
            json.dump(accounts, output, indent=2)
        os.replace(tmp, ACCOUNTS_PATH)
        self.accounts = accounts

    def is_admin(self, username):
        return self.accounts.get(username, {}).get("role") == "admin"

    def is_locked(self, username):
        self.refresh_accounts()
        return bool(self.accounts.get(username, {}).get("locked"))

    def lock_reason(self, username):
        return self.accounts.get(username, {}).get("locked_reason") or "locked by security policy"

    def unlock_account(self, actor, username):
        self.refresh_accounts()
        if not self.is_admin(actor) or username not in self.accounts or self.is_admin(username):
            raise PermissionError("This account cannot be unlocked.")
        record = {key: value for key, value in self.accounts[username].items()
                  if key not in (*LOCK_FIELDS, "face_id_failures")}
        self.save_accounts({**self.accounts, username: record}, preserve_locks=False)
        self.send_security_event("account_unlocked", actor=actor, username=username)

    def check_password(self, username, password):
        self.refresh_accounts()
        record = self.accounts.get(username, {})
        if record.get("locked"):
            result, success = "locked", False
        else:
            success = verify_password(password, record)
            result = "success" if success else "failure"
        self.send_security_event("login_attempt", username=username, result=result)
        return success

    def face_id_locked(self, username):
        self.refresh_accounts()
        return self.accounts.get(username, {}).get("face_id_failures", 0) >= MAX_FACE_FAILURES

    def record_face_failure(self, username):
        self.refresh_accounts()
        record = self.accounts[username]
        failures = min(record.get("face_id_failures", 0) + 1, MAX_FACE_FAILURES)
        updated = {**record, "face_id_failures": failures}
        try:
            self.save_accounts({**self.accounts, username: updated})
        except OSError:
            # Fail closed for this process if the count could not be saved.
            self.accounts[username] = {**record, "face_id_failures": MAX_FACE_FAILURES}
            raise

    def clear_face_failures(self, username):
        self.refresh_accounts()
        record = self.accounts[username]
        if "face_id_failures" in record:
            updated = record.copy()
            del updated["face_id_failures"]
            self.save_accounts({**self.accounts, username: updated})

    def authorize_admin(self, password):
        return next((name for name, record in self.accounts.items()
                     if self.is_admin(name) and not record.get("change_required")
                     and verify_password(password, record)), None)

    @staticmethod
    def validate_password(password, confirmation):
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        if password != confirmation:
            raise ValueError("Passwords do not match.")

    def replace_temporary_password(self, username, current, password, confirmation):
        self.refresh_accounts()
        record = self.accounts[username]
        if not record.get("change_required") or not verify_password(current, record):
            raise ValueError("Password change could not be authorized.")
        self.validate_password(password, confirmation)
        if password == current:
            raise ValueError("Choose a different password.")
        updated = {**record, **hash_password(password), "change_required": False}
        self.save_accounts({**self.accounts, username: updated})
        self.send_security_event("password_changed", username=username)

    def load_faces(self):
        owners = {face_key(name): name for name in self.accounts if not self.is_admin(name)}
        explicit = {record["face_file"]: name for name, record in self.accounts.items()
                    if not self.is_admin(name) and isinstance(record.get("face_file"), str)}
        self.enrolled.clear()
        for path in sorted(FACES.glob("*_face.npy")):
            stem = path.stem.removesuffix("_face")
            owner = explicit.get(path.name) or owners.get(face_key(stem))
            try:
                embedding = np.load(path, allow_pickle=False)
                if (embedding.shape not in ((1, 128), (128,))
                        or not np.issubdtype(embedding.dtype, np.floating)
                        or not np.isfinite(embedding).all()):
                    raise ValueError("Invalid SFace embedding")
            except (OSError, ValueError) as exc:
                LOGGER.warning("Skipping %s: %s", path.name, exc)
                continue
            self.enrolled[path] = (owner, stem.replace("_", " ").title(),
                                   embedding.reshape(1, 128).astype(np.float32))

    def validate_username(self, username):
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username) or not face_key(username)
                or face_key(username) in {face_key(name) for name in self.accounts}
                or face_key(username) in {
                    face_key(path.stem.removesuffix("_face"))
                    for path in FACES.glob("*_face.npy")
                }):
            raise ValueError("Choose a unique username using letters, digits, _ or -.")

    def create_account(self, actor, username, password, confirmation, frame, faces):
        self.refresh_accounts()
        if not self.is_admin(actor) or self.accounts[actor].get("change_required"):
            raise PermissionError("Administrator authorization is required.")
        self.validate_username(username)
        self.validate_password(password, confirmation)
        if frame is None or len(faces) != 1:
            raise ValueError("Show exactly one face before saving.")
        record = {"role": "user", **hash_password(password), "change_required": False}
        embedding = self.embedding(frame, faces[0])
        FACES.mkdir(exist_ok=True)
        target = FACES / f"{face_key(username)}_face.npy"
        record["face_file"] = target.name
        with target.open("xb") as output:
            try:
                np.save(output, embedding, allow_pickle=False)
            except Exception:
                output.close()
                target.unlink()
                raise
        try:
            self.save_accounts({**self.accounts, username: record})
        except OSError:
            target.unlink()
            raise
        self.load_faces()
        self.send_security_event("account_created", actor=actor, username=username)

    def migrate_faces(self):
        updated = self.accounts.copy()
        reserved = {"root", *(face_key(name) for name in updated)}
        for path, (owner, _, _) in self.enrolled.items():
            stem = path.stem.removesuffix("_face")
            key = face_key(stem)
            if owner is not None or not key or key in reserved:
                continue
            # Keep established capitalization such as JZ and display lowercase
            # legacy names as Len or John_Doe.
            parts = re.sub(r"[ -]+", "_", stem).strip("_").split("_")
            name = "_".join(part.capitalize() if part.islower() else part for part in parts)
            updated[name] = {"role": "user", **hash_password(f"Password_{name}"),
                             "change_required": False, "face_file": path.name}
            reserved.add(key)
        if updated != self.accounts:
            self.save_accounts(updated)
            self.load_faces()

    def delete_account(self, actor, username):
        self.refresh_accounts()
        if not self.is_admin(actor) or username not in self.accounts or self.is_admin(username):
            raise PermissionError("This account cannot be deleted.")
        updated = self.accounts.copy()
        del updated[username]
        moved = []
        try:
            for path, (owner, _, _) in self.enrolled.items():
                if owner == username:
                    backup = path.with_suffix(f".{uuid.uuid4().hex}.deleted")
                    path.rename(backup)
                    moved.append((path, backup))
            self.save_accounts(updated)
        except OSError:
            for path, backup in moved:
                backup.rename(path)
            raise
        for _, backup in moved:
            try:
                backup.unlink()
            except OSError as exc:
                LOGGER.warning("Could not remove retired template %s: %s", backup.name, exc)
        self.load_faces()
        self.send_security_event("account_deleted", actor=actor, username=username)

    def detect(self, frame):
        if self.detector is None:
            self.detector = cv2.FaceDetectorYN.create(str(MODELS / "yunet.onnx"), "", (320, 320), 0.9)
        height, width = frame.shape[:2]
        self.detector.setInputSize((width, height))
        _, faces = self.detector.detect(frame)
        return faces if faces is not None else ()

    def embedding(self, frame, face):
        if self.recognizer is None:
            self.recognizer = cv2.FaceRecognizerSF.create(str(MODELS / "sface.onnx"), "")
        return self.recognizer.feature(self.recognizer.alignCrop(frame, face))

    def predict_liveness(self, frame, bbox):
        if not self.liveness_initialized:
            self.liveness_initialized = True
            try:
                from liveness import LivenessDetector

                self.liveness_detector = LivenessDetector(MODELS / "MiniFASNetV2.onnx")
            except Exception:
                LOGGER.exception("Could not load MiniFASNetV2")
        if self.liveness_detector is not None:
            try:
                state, live_probability = self.liveness_detector.assess(frame, bbox)
                if state == UNDECIDED:
                    return UNDECIDED, None, None
                if math.isfinite(live_probability):
                    confidence = live_probability if state == LIVE else 1.0 - live_probability
                    return state, round(confidence, 4), round(live_probability, 4)
            except Exception:
                LOGGER.exception("MiniFASNetV2 inference failed")
        return "unavailable", None, None

    def analyze_face(self, frame, face, requested_user=None):
        bbox = list(map(int, face[:4]))
        features = self.embedding(frame, face)
        matches = [
            (float(self.recognizer.match(ref, features, cv2.FaceRecognizerSF_FR_COSINE)),
             owner, label)
            for owner, label, ref in self.enrolled.values()
        ]
        score, owner, label = max(
            (match for match in matches if math.isfinite(match[0])),
            key=lambda match: match[0], default=(None, None, None)
        )
        recognition_pass = score is not None and score >= THRESHOLD
        liveness, confidence, live_probability = self.predict_liveness(frame, bbox)
        if not recognition_pass:
            identity_result = "unknown"
        elif requested_user is not None and owner != requested_user:
            identity_result = "wrong_identity"
        else:
            identity_result = "recognized"
        # "undecided" (face too close to the frame edge) is never a spoof verdict; the
        # login flow skips such frames and the diagnostic view just shows the hint.
        if liveness == "unavailable":
            result = "liveness_unavailable"
        elif liveness == SPOOF:
            result = "spoof"
        else:
            result = identity_result
        return {"identity": (owner or label) if recognition_pass else None,
                "similarity": round(score, 4) if score is not None else None,
                "recognition_pass": recognition_pass, "liveness": liveness,
                "liveness_pass": liveness == "live", "liveness_score": confidence,
                "live_probability": live_probability,
                "identity_result": identity_result,
                "result": result, "bbox": bbox}

    def send_security_event(self, event, **details):
        payload = {"event": event, "timestamp": datetime.now().astimezone().isoformat(),
                   "session_id": self.session_id, **details}
        try:
            self.sender.sendto(sign_event(payload), UDP_ADDRESS)
        except OSError as exc:
            LOGGER.warning("UDP send failed: %s", exc)
            return False
        return True

    def log_attempt(self, results, *, mode, requested_user=None, actor=None):
        self.attempt_id += 1
        timestamp = datetime.now().astimezone().isoformat()
        sent = True
        for index, result in enumerate(results, start=1):
            delivered = self.send_security_event(
                "recognition_attempt", timestamp=timestamp, attempt_id=self.attempt_id,
                face_index=index, face_count=len(results), threshold=THRESHOLD,
                mode=mode, requested_user=requested_user, logged_by=actor or requested_user,
                authenticated=mode == "authentication" and result["result"] == "recognized",
                **result
            )
            sent = sent and delivered
        return sent

