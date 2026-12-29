"""Synthesize an original ambient score for the promo from timeline.json.

Everything is generated from sine partials, decaying plucks and filtered
noise with NumPy; no samples or third-party recordings are used. Sections
follow the narration cues so the mood changes with the story:

    cold open -> product tour -> simulated attack -> breach hit
    -> response -> recovery -> end card
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import soundfile as sf

RATE = 48_000
BEAT = 60 / 112       # 112 BPM
CHORD = 8 * BEAT      # two bars

# name: (bass MIDI note, pad MIDI notes)
CHORDS = {
    "F": (41, (53, 57, 60, 65)),
    "C": (36, (52, 55, 60, 64)),
    "Dm": (38, (50, 53, 57, 62)),
    "Dm9": (38, (50, 53, 57, 64)),
    "Bb": (34, (50, 53, 58, 62)),
    "Gm": (31, (50, 55, 58, 62)),
    "Am": (33, (52, 57, 60, 64)),
    "Asus": (33, (52, 57, 62, 64)),
    "Dm6": (38, (50, 53, 58, 62)),
}


def hz(midi: float) -> float:
    return 440.0 * 2 ** ((midi - 69) / 12)


class Score:
    def __init__(self, seconds: float) -> None:
        self.n = int(seconds * RATE) + RATE
        self.dry = np.zeros((self.n, 2), dtype=np.float64)   # goes through reverb
        self.low = np.zeros((self.n, 2), dtype=np.float64)   # stays dry (bass, kicks)

    def _add(self, buf: np.ndarray, start: float, mono: np.ndarray, pan: float = 0.0) -> None:
        i = int(start * RATE)
        if i >= self.n or i + mono.size <= 0:
            return
        if i < 0:
            mono, i = mono[-i:], 0
        mono = mono[: self.n - i]
        left, right = np.cos((pan + 1) * np.pi / 4), np.sin((pan + 1) * np.pi / 4)
        buf[i:i + mono.size, 0] += mono * left
        buf[i:i + mono.size, 1] += mono * right

    def pad(self, start: float, dur: float, notes, level: float, bright: float) -> None:
        """Slow-swelling chord: detuned sine pairs with a few soft harmonics."""
        fade = min(1.6, dur / 2)
        t = np.arange(int((dur + fade) * RATE)) / RATE
        env = np.minimum(1, t / fade) * np.minimum(1, (dur + fade - t) / fade)
        env = np.sin(env * np.pi / 2) ** 2
        for k, note in enumerate(notes):
            f = hz(note)
            for detune, pan in ((-0.0025, -0.6), (0.0025, 0.6)):
                tone = np.zeros_like(t)
                for h, amp in ((1, 1.0), (2, 0.55 * bright), (3, 0.34 * bright), (4, 0.20 * bright), (5, 0.11 * bright), (6, 0.06 * bright)):
                    tone += amp * np.sin(2 * np.pi * f * h * (1 + detune) * t + k * 1.3 + h)
                wobble = 1 + 0.12 * np.sin(2 * np.pi * (0.11 + 0.03 * k) * t + k)
                self._add(self.dry, start, tone * env * wobble * level, pan * (0.4 + 0.15 * k))

    def bass(self, start: float, dur: float, note: int, level: float) -> None:
        fade = min(1.0, dur / 2)
        t = np.arange(int((dur + fade) * RATE)) / RATE
        env = np.minimum(1, t / fade) * np.minimum(1, (dur + fade - t) / fade)
        f = hz(note)
        tone = np.sin(2 * np.pi * f * t) + 0.25 * np.sin(4 * np.pi * f * t)
        self._add(self.low, start, tone * env * level)

    def pluck(self, start: float, note: float, level: float, pan: float, decay: float = 0.22) -> None:
        t = np.arange(int(1.2 * RATE)) / RATE
        f = hz(note)
        tone = np.sin(2 * np.pi * f * t) * np.exp(-t / decay) + 0.35 * np.sin(4 * np.pi * f * t) * np.exp(-t / (decay * 0.5))
        tone *= np.minimum(1, t / 0.004)
        self._add(self.dry, start, tone * level, pan)

    def kick(self, start: float, level: float, top: float = 85.0, bottom: float = 42.0, decay: float = 0.16) -> None:
        t = np.arange(int(0.7 * RATE)) / RATE
        freq = bottom + (top - bottom) * np.exp(-t / 0.045)
        phase = 2 * np.pi * np.cumsum(freq) / RATE
        self._add(self.low, start, np.sin(phase) * np.exp(-t / decay) * np.minimum(1, t / 0.003) * level)

    def shaker(self, start: float, level: float, pan: float) -> None:
        """Short bright noise tick for the off-beats."""
        if not hasattr(self, "_shaker"):
            rng = np.random.default_rng(11)
            n = int(0.09 * RATE)
            burst = np.diff(rng.standard_normal(n + 1))          # first difference = gentle high-pass
            t = np.arange(n) / RATE
            self._shaker = burst / np.max(np.abs(burst)) * np.exp(-t / 0.022) * np.minimum(1, t / 0.002)
        self._add(self.dry, start, self._shaker * level, pan)

    def noise(self, start: float, dur: float, level: float, rising: bool, seed: int) -> None:
        rng = np.random.default_rng(seed)
        n = int(dur * RATE)
        white = rng.standard_normal(n)
        spectrum = np.fft.rfft(white)
        freqs = np.fft.rfftfreq(n, 1 / RATE)
        spectrum *= np.exp(-((np.log2(np.maximum(freqs, 1) / 1800)) ** 2) / 2.2)   # band around 1.8 kHz
        shaped = np.fft.irfft(spectrum, n)
        shaped /= np.max(np.abs(shaped)) + 1e-9
        ramp = np.linspace(0, 1, n)
        env = ramp ** 2.2 if rising else np.exp(-ramp * 5.0)
        self._add(self.dry, start, shaped * env * level, 0.0)


def progression(score: Score, start: float, end: float, names, level: float, bright: float,
                arp: float = 0.0, arp_octave: int = 12, beat_kick: float = 0.0,
                heartbeat: float = 0.0, tick: float = 0.0, shaker: float = 0.0) -> None:
    index = 0
    t = start
    while t < end - 0.2:
        name = names[index % len(names)]
        dur = min(CHORD, end - t)
        bass_note, notes = CHORDS[name]
        score.pad(t, dur, notes, level, bright)
        score.pad(t, dur, [n + 12 for n in notes[2:]], level * 0.42 * bright, bright * 0.6)   # airy upper voices
        score.bass(t, dur, bass_note + 12 if bass_note < 41 else bass_note, level * 0.95)
        steps = int(round(dur / (BEAT / 2)))
        pattern = (0, 2, 1, 2, 3, 2, 1, 2)
        for s in range(steps):
            when = t + s * BEAT / 2
            if arp > 0:
                note = notes[pattern[s % 8]] + arp_octave
                accent = 1.0 if s % 4 == 0 else 0.62
                score.pluck(when, note, arp * accent * 2.4, pan=0.55 * (1 if s % 2 else -1))
            if shaker > 0:
                score.shaker(when, shaker * (1.0 if s % 2 else 0.45), pan=0.3 if s % 2 else -0.3)
            if tick > 0 and s % 2 == 0:
                score.pluck(when, 86, tick * 2.0 * (1.0 if s % 8 == 0 else 0.55), pan=0.0, decay=0.06)
            if beat_kick > 0 and s % 2 == 0:
                score.kick(when, beat_kick * 0.6 * (1.0 if s % 8 == 0 else 0.7), top=120, bottom=58)
            if heartbeat > 0 and s % 4 == 0:
                score.kick(when, heartbeat * 0.75, top=115, bottom=56, decay=0.18)
                score.kick(when + 0.27, heartbeat * 0.5, top=100, bottom=52, decay=0.15)
        t += CHORD
        index += 1


def reverb(dry: np.ndarray, seconds: float = 2.6, seed: int = 7) -> np.ndarray:
    rng = np.random.default_rng(seed)
    n = int(seconds * RATE)
    t = np.arange(n) / RATE
    out = np.zeros((dry.shape[0] + n, 2))
    size = 1 << int(np.ceil(np.log2(dry.shape[0] + n)))
    freqs = np.fft.rfftfreq(size, 1 / RATE)
    damp = 1 / (1 + (freqs / 5200) ** 2)
    for ch in range(2):
        impulse = rng.standard_normal(n) * np.exp(-t / (seconds / 5.5)) * np.minimum(1, t / 0.012)
        wet = np.fft.irfft(np.fft.rfft(dry[:, ch], size) * np.fft.rfft(impulse, size) * damp, size)
        out[:, ch] = wet[: out.shape[0]]
    return out[: dry.shape[0]] / (np.max(np.abs(out)) + 1e-9)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeline", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    timeline = json.loads(Path(args.timeline).read_text(encoding="utf-8"))
    cue = {seg["id"]: seg["start"] for seg in timeline["segments"]}
    total = float(timeline["total"])

    logo, tour = cue["a3"] - 0.25, cue["b1"] - 0.35
    sim, attack = cue["i1"] - 0.4, cue["j1"] - 0.35
    hit = cue["k1"] + 2.9
    respond, recover, finale = cue["l2"] - 0.3, cue["n0"] - 0.3, cue["p1"] - 0.4

    score = Score(total)
    # cold open: one dark, still chord
    progression(score, 0.0, logo, ["Dm9"], level=0.030, bright=0.4, tick=0.010)
    score.noise(logo - 1.3, 1.3, 0.05, rising=True, seed=1)
    # logo, then the feature tour: warm and steady
    progression(score, logo, tour, ["F", "Bb", "C"], level=0.040, bright=0.95, arp=0.018)
    progression(score, tour, sim, ["F", "C", "Dm", "Bb", "F", "Am", "Bb", "C"], level=0.034, bright=0.95,
                arp=0.026, beat_kick=0.060, shaker=0.016)
    # simulated attack: minor, heartbeat, ticking clock
    progression(score, sim, attack, ["Dm9"], level=0.034, bright=0.5, heartbeat=0.10)
    progression(score, attack, hit, ["Dm", "Dm6", "Gm", "Asus"], level=0.036, bright=0.6,
                heartbeat=0.13, tick=0.022, arp=0.008, arp_octave=0)
    # the breach
    score.noise(hit - 1.4, 1.4, 0.10, rising=True, seed=2)
    score.kick(hit, 0.34, top=140, bottom=46, decay=0.8)
    score.noise(hit, 2.2, 0.06, rising=False, seed=3)
    progression(score, hit, respond, ["Dm", "Bb"], level=0.036, bright=0.45, heartbeat=0.09)
    # response: determined
    progression(score, respond, recover, ["Dm", "Bb", "F", "C"], level=0.036, bright=0.85,
                arp=0.024, beat_kick=0.070, shaker=0.014)
    # recovery and end card: resolved, brighter
    progression(score, recover, finale, ["F", "C", "Bb", "C"], level=0.038, bright=0.95, arp=0.026, beat_kick=0.060,
                shaker=0.016)
    progression(score, finale, total + 0.5, ["F", "Bb", "C", "F"], level=0.044, bright=1.0, arp=0.028, beat_kick=0.050,
                shaker=0.014)

    wet = reverb(score.dry)
    mix = score.dry * 0.75 + wet * 0.38 * np.max(np.abs(score.dry)) + score.low
    mix = mix[: int(total * RATE)]
    fade = int(3.5 * RATE)
    mix[-fade:] *= np.linspace(1, 0, fade)[:, None] ** 1.5
    mix[: int(0.4 * RATE)] *= np.linspace(0, 1, int(0.4 * RATE))[:, None]
    mix -= mix.mean(axis=0)
    mix *= 0.7 / np.max(np.abs(mix))
    sf.write(args.out, mix.astype(np.float32), RATE)
    rms = 20 * np.log10(np.sqrt(np.mean(mix ** 2)))
    print(f"music {total:.2f}s  peak 0.70  rms {rms:.1f} dBFS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
