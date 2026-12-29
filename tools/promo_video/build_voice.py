"""Synthesize the promo narration locally and derive the video timeline.

Inputs:  narration.json (this directory), a Kokoro ONNX model and voice file.
Outputs: <work>/vo/<id>.wav, <work>/voice.wav, <work>/timeline.json and
         <work>/captions.srt.

Every visual cue in storyboard.html is resolved against timeline.json, so the
picture follows the measured narration instead of hand-tuned timestamps.
An optional faster-whisper model adds per-word times and a transcript check.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

import numpy as np
import soundfile as sf

HERE = Path(__file__).resolve().parent
VOICE_RATE = 24_000
OUT_RATE = 48_000


def _trim(audio: np.ndarray, rate: int, threshold: float = 0.004) -> np.ndarray:
    """Remove leading/trailing silence, keeping short natural shoulders."""
    loud = np.flatnonzero(np.abs(audio) > threshold)
    if loud.size == 0:
        return audio
    start = max(0, int(loud[0]) - int(0.03 * rate))
    stop = min(audio.size, int(loud[-1]) + int(0.12 * rate))
    return audio[start:stop]


def _resample(audio: np.ndarray, source: int, target: int) -> np.ndarray:
    result = subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-f", "f32le", "-ar", str(source), "-ac", "1",
         "-i", "pipe:0", "-af", "aresample=resampler=soxr", "-ar", str(target),
         "-f", "f32le", "pipe:1"],
        input=audio.astype("<f4").tobytes(), capture_output=True, check=True,
    )
    return np.frombuffer(result.stdout, dtype="<f4").copy()


def _srt_time(seconds: float) -> str:
    millis = int(round(seconds * 1000))
    hours, millis = divmod(millis, 3_600_000)
    minutes, millis = divmod(millis, 60_000)
    secs, millis = divmod(millis, 1000)
    return f"{hours:02d}:{minutes:02d}:{secs:02d},{millis:03d}"


def _norm(text: str) -> list[str]:
    return re.findall(r"[a-z0-9']+", text.lower())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, help="Kokoro ONNX model path")
    parser.add_argument("--voices", required=True, help="Kokoro voices .npz path")
    parser.add_argument("--whisper", help="optional faster-whisper model directory")
    parser.add_argument("--work", required=True, help="output working directory")
    args = parser.parse_args()

    from kokoro_onnx import Kokoro

    spec = json.loads((HERE / "narration.json").read_text(encoding="utf-8"))
    work = Path(args.work)
    (work / "vo").mkdir(parents=True, exist_ok=True)
    engine = Kokoro(args.model, args.voices)
    voice = spec["voice"]
    if isinstance(voice, dict):   # weighted blend of voice styles, e.g. {"af_heart": 0.5, "af_sarah": 0.5}
        styles = np.load(args.voices)
        voice = sum(weight * styles[name] for name, weight in voice.items()).astype(np.float32)
    whisper = None
    if args.whisper:
        from faster_whisper import WhisperModel

        whisper = WhisperModel(args.whisper, device="cpu", compute_type="int8")

    cursor = float(spec["lead_in"])
    segments: list[dict] = []
    clips: list[tuple[float, np.ndarray]] = []
    for item in spec["segments"]:
        audio, rate = engine.create(
            item["say"], voice=voice, speed=float(spec["speed"]), lang="en-us"
        )
        audio = _trim(np.asarray(audio, dtype=np.float32), rate)
        sf.write(work / "vo" / f"{item['id']}.wav", audio, rate)
        duration = audio.size / rate
        words: list[dict] = []
        heard = ""
        if whisper is not None:
            parts, _ = whisper.transcribe(_resample(audio, rate, 16_000), word_timestamps=True)
            for part in parts:
                heard += part.text
                for word in part.words or []:
                    token = "".join(_norm(word.word))
                    if token:
                        words.append({"w": token, "t": round(cursor + float(word.start), 3)})
        caption = item.get("caption", item["say"])
        segments.append({
            "id": item["id"],
            "chapter": item.get("chapter"),
            "start": round(cursor, 3),
            "end": round(cursor + duration, 3),
            "caption": caption,
            "heard": heard.strip(),
            "words": words,
        })
        clips.append((cursor, audio))
        cursor += duration + float(item.get("gap", spec["default_gap"]))

    last_end = segments[-1]["end"]
    total = round(last_end + float(spec["tail"]), 3)
    voice = np.zeros(int(total * OUT_RATE) + OUT_RATE, dtype=np.float32)
    for start, audio in clips:
        up = _resample(audio, VOICE_RATE, OUT_RATE)
        offset = int(start * OUT_RATE)
        voice[offset:offset + up.size] += up
    sf.write(work / "voice.wav", voice[: int(total * OUT_RATE)], OUT_RATE)

    timeline = {"fps": 30, "total": total, "segments": segments}
    (work / "timeline.json").write_text(json.dumps(timeline, indent=1), encoding="utf-8")

    lines: list[str] = []
    for index, seg in enumerate(segments, 1):
        lines += [str(index), f"{_srt_time(seg['start'])} --> {_srt_time(seg['end'] + 0.15)}",
                  seg["caption"], ""]
    (work / "captions.srt").write_text("\n".join(lines), encoding="utf-8")

    print(f"total {total:.2f}s, {len(segments)} segments")
    for seg in segments:
        note = ""
        if whisper is not None:
            note = "   HEARD: " + seg["heard"]
        print(f"{seg['id']:>3} {seg['start']:7.2f}-{seg['end']:7.2f}{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
