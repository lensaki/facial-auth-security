"""Passive liveness inference for the bundled MiniFASNetV2-SE ONNX model."""
from pathlib import Path

import cv2
import numpy as np
import onnxruntime as ort

# A frame is only called "spoof" when P(spoof) >= SPOOF_THRESHOLD. The model's bare
# argmax (P(spoof) > 0.5) flagged real faces; raise this to be more lenient.
SPOOF_THRESHOLD = 0.585
# An attempt is only judged spoof when the mean P(spoof) over the last SPOOF_FRAMES
# decided frames is >= SPOOF_THRESHOLD (see decide_liveness).
SPOOF_FRAMES = 5
# If more than this fraction of the 1.5x expanded crop lies outside the frame, the
# crop is mostly synthetic reflected padding, which the model can mistake for a
# spoof artifact. Such frames are "undecided" (user should move into the frame).
MAX_PADDING_FRACTION = 0.10

LIVE, SPOOF, UNDECIDED = "live", "spoof", "undecided"


def decide_liveness(live_probabilities, window=SPOOF_FRAMES, threshold=SPOOF_THRESHOLD):
    """Judge an attempt from per-frame P(live) values (None = undecided frame).

    Returns "spoof" only if at least `window` decided frames exist and their mean
    P(spoof) over the last `window` is >= threshold; "undecided" if there are not
    yet enough decided frames; otherwise "live".
    """
    decided = [p for p in live_probabilities if p is not None][-window:]
    if len(decided) < window:
        return UNDECIDED
    mean_spoof = 1.0 - sum(decided) / len(decided)
    return SPOOF if mean_spoof >= threshold else LIVE


class LivenessDetector:
    """Classify an expanded YuNet face crop as live or spoof."""

    def __init__(self, model_path):
        model_path = Path(model_path)
        if not model_path.is_file():
            raise FileNotFoundError(f"Liveness model not found: {model_path}")

        self.session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
        model_input = self.session.get_inputs()[0]
        self.input_name = model_input.name
        input_shape = model_input.shape
        if len(input_shape) != 4 or input_shape[1] not in (3, "3"):
            raise ValueError(f"Expected an NCHW RGB model input, got {input_shape}")
        height, width = input_shape[2:]
        if not isinstance(height, int) or not isinstance(width, int) or height != width:
            raise ValueError(f"Expected a fixed square model input, got {input_shape}")
        self.input_size = width

    @staticmethod
    def _crop_box(bbox, expansion=1.5):
        x, y, width, height = bbox
        if width <= 0 or height <= 0:
            raise ValueError("Face bounding box must have positive dimensions")

        side = max(1, int(round(max(width, height) * expansion)))
        center_x = x + width / 2
        center_y = y + height / 2
        left = int(round(center_x - side / 2))
        top = int(round(center_y - side / 2))
        return left, top, left + side, top + side

    @classmethod
    def padding_fraction(cls, frame_shape, bbox):
        """Fraction of the expanded square crop that lies outside the frame."""
        left, top, right, bottom = cls._crop_box(bbox)
        frame_height, frame_width = frame_shape[:2]
        inside_w = max(0, min(frame_width, right) - max(0, left))
        inside_h = max(0, min(frame_height, bottom) - max(0, top))
        return 1.0 - (inside_w * inside_h) / ((right - left) * (bottom - top))

    @classmethod
    def _expanded_crop(cls, frame, bbox, expansion=1.5):
        left, top, right, bottom = cls._crop_box(bbox, expansion)
        frame_height, frame_width = frame.shape[:2]
        crop = frame[max(0, top):min(frame_height, bottom),
                     max(0, left):min(frame_width, right)]
        if crop.size == 0:
            raise ValueError("Face bounding box does not overlap the frame")

        crop = cv2.copyMakeBorder(
            crop,
            max(0, -top),
            max(0, bottom - frame_height),
            max(0, -left),
            max(0, right - frame_width),
            cv2.BORDER_REFLECT_101,
        )
        return crop

    def _preprocess(self, frame, bbox):
        crop = self._expanded_crop(frame, bbox)
        crop = cv2.cvtColor(crop, cv2.COLOR_BGR2RGB)

        height, width = crop.shape[:2]
        scale = self.input_size / max(height, width)
        resized_width = max(1, int(width * scale))
        resized_height = max(1, int(height * scale))
        interpolation = cv2.INTER_LANCZOS4 if scale > 1 else cv2.INTER_AREA
        crop = cv2.resize(crop, (resized_width, resized_height), interpolation=interpolation)

        pad_width = self.input_size - resized_width
        pad_height = self.input_size - resized_height
        left = pad_width // 2
        top = pad_height // 2
        crop = cv2.copyMakeBorder(
            crop,
            top,
            pad_height - top,
            left,
            pad_width - left,
            cv2.BORDER_REFLECT_101,
        )
        tensor = crop.transpose(2, 0, 1).astype(np.float32) / 255.0
        return tensor[np.newaxis, ...]

    def live_probability(self, frame, bbox):
        """Raw P(live) from the model for one frame (no threshold, no padding check)."""
        tensor = self._preprocess(frame, bbox)
        logits = self.session.run(None, {self.input_name: tensor})[0]
        logits = np.asarray(logits).reshape(-1)
        if logits.size != 2:
            raise ValueError(f"Expected Real/Spoof logits, received shape {logits.shape}")

        probabilities = np.exp(logits - np.max(logits))
        probabilities /= probabilities.sum()
        return float(probabilities[0])

    def assess(self, frame, bbox):
        """Return (state, live_probability) for one frame.

        state is "spoof" only if P(spoof) >= SPOOF_THRESHOLD, "undecided" (with
        live_probability None) if the face is too close to the frame edge, else "live".
        """
        if self.padding_fraction(frame.shape, bbox) > MAX_PADDING_FRACTION:
            return UNDECIDED, None
        live_probability = self.live_probability(frame, bbox)
        if 1.0 - live_probability >= SPOOF_THRESHOLD:
            return SPOOF, live_probability
        return LIVE, live_probability

    def predict(self, frame, bbox):
        """Return (is_live, confidence_of_predicted_class, live_probability).

        Undecided frames (face too near the edge) are reported as not spoof, with
        live_probability None; use assess() to tell them apart.
        """
        state, live_probability = self.assess(frame, bbox)
        if live_probability is None:
            return True, 0.0, None
        is_live = state != SPOOF
        return is_live, (live_probability if is_live else 1.0 - live_probability), live_probability
