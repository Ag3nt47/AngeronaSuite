"""Mix narration with the score and encode the rendered frames for YouTube.

    python assemble.py --work <dir> --frames <dir> --out <video.mp4>

Audio: narration is levelled to about -17 LUFS, the score ducks under it, and
the mix is normalised to about -14 LUFS with a -1.5 dBTP ceiling.
Video: H.264 High, yuv420p, BT.709, closed GOP, AAC 48 kHz, fast start.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path


def run(cmd: list[str]) -> str:
    done = subprocess.run(cmd, capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(done.stderr[-3000:])
    return done.stderr


def loudness(path: Path) -> float:
    log = run(["ffmpeg", "-hide_banner", "-nostats", "-i", str(path), "-af", "ebur128=peak=true", "-f", "null", "-"])
    summary = log[log.rindex("Summary:"):]
    return float(re.search(r"I:\s+(-?[\d.]+) LUFS", summary).group(1))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True)
    parser.add_argument("--frames")
    parser.add_argument("--out")
    parser.add_argument("--crf", default="20")
    parser.add_argument("--gop", default="60", help="keyframe interval in frames")
    args = parser.parse_args()
    work = Path(args.work)
    timeline = json.loads((work / "timeline.json").read_text(encoding="utf-8"))
    total = float(timeline["total"])

    voice_fx = work / "voice_fx.wav"
    run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(work / "voice.wav"), "-af",
         "highpass=f=75,acompressor=threshold=-21dB:ratio=2.5:attack=8:release=140:makeup=2,"
         "equalizer=f=3200:t=q:w=1.2:g=1.5", "-ar", "48000", str(voice_fx)])
    voice_gain = -17.0 - loudness(voice_fx)
    music_gain = -26.0 - loudness(work / "music.wav")

    premix = work / "premix.wav"
    graph = (
        f"[0:a]volume={voice_gain:.2f}dB,aformat=channel_layouts=stereo,asplit=2[v][key];"
        f"[1:a]volume={music_gain:.2f}dB[m];"
        "[m][key]sidechaincompress=threshold=0.015:ratio=4:attack=30:release=700:makeup=1[duck];"
        "[v][duck]amix=inputs=2:normalize=0[out]"
    )
    run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(voice_fx), "-i", str(work / "music.wav"),
         "-filter_complex", graph, "-map", "[out]", "-t", f"{total:.3f}", str(premix)])
    final_gain = -14.3 - loudness(premix)
    mix = work / "mix.wav"
    run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(premix), "-af",
         f"volume={final_gain:.2f}dB,alimiter=limit=0.84:attack=3:release=60:level=disabled",
         "-ar", "48000", str(mix)])
    print(f"voice {voice_gain:+.1f} dB, music {music_gain:+.1f} dB, final {final_gain:+.1f} dB -> {loudness(mix):.1f} LUFS")

    if args.frames and args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(timeline["fps"]),
             "-i", str(Path(args.frames) / "f%06d.jpg"), "-i", str(mix),
             "-c:v", "libx264", "-preset", "slow", "-crf", args.crf, "-profile:v", "high",
             "-pix_fmt", "yuv420p", "-g", args.gop, "-bf", "2", "-flags", "+cgop",
             "-vf", "scale=in_range=full:out_range=tv:out_color_matrix=bt709,format=yuv420p",
             "-color_primaries", "bt709", "-color_trc", "bt709", "-colorspace", "bt709", "-color_range", "tv",
             "-c:a", "aac", "-b:a", "320k", "-ar", "48000", "-movflags", "+faststart",
             "-metadata", "title=Angerona Security Suite: feature tour and simulated breach",
             "-metadata", "comment=Simulated scenario with synthetic data. No host was attacked or changed.",
             "-shortest", str(out)])
        print(out, f"{out.stat().st_size / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
