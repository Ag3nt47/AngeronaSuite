# Promotional video source

Reproducible source for `docs/media/promo/angerona-promo.mp4`: a feature tour
followed by a simulated breach (detect, stop, remove, recover).

**Simulation only.** The breach sequence is an animated illustration built
from synthetic data. Nothing here scans, attacks or changes a host. Application
views are the repository's published synthetic DEMO screenshots.

## Files

| File | Purpose |
| --- | --- |
| `narration.json` | Narration text, caption text, pauses and chapter names. |
| `build_voice.py` | Synthesizes the narration locally and writes `timeline.json` and captions. |
| `storyboard.html` | Every scene. `seek(seconds)` draws one deterministic frame from the timeline. |
| `render.cjs` | Renders frames, stills or the thumbnail with headless Chromium (Playwright). |
| `build_music.py` | Generates the original score with NumPy; no samples or recordings. |
| `assemble.py` | Mixes voice and score, then encodes H.264 + AAC for YouTube. |
| `build_youtube.py` | Writes the upload sheet with chapters taken from the timeline. |

Visual cues are written as narration cue names plus an offset, for example
`data-in="j3+2.8"`, so the picture follows the measured voice track.

## Rebuild

Requirements: Python with `kokoro-onnx`, `soundfile` and `numpy`; Node with
Playwright and Chromium; `ffmpeg`; the Inter and JetBrains Mono fonts. The
narration uses the Apache-2.0 Kokoro 82M ONNX model with a blend of its
`af_heart` and `af_sarah` voices, which are downloaded separately and are not part of this repository.
`faster-whisper` is optional and only checks that the narration transcribes
back correctly.

```sh
WORK=/tmp/angerona-promo
python tools/promo_video/build_voice.py --model kokoro.onnx --voices voices.npz --work "$WORK"
python tools/promo_video/build_music.py --timeline "$WORK/timeline.json" --out "$WORK/music.wav"
node tools/promo_video/render.cjs --timeline "$WORK/timeline.json" --out "$WORK/frames" \
    --scale 1.3333334 --from 0 --to 999999
python tools/promo_video/assemble.py --work "$WORK" --frames "$WORK/frames" \
    --out docs/media/promo/angerona-promo.mp4
node tools/promo_video/render.cjs --timeline "$WORK/timeline.json" --out "$WORK" \
    --thumb docs/media/promo/angerona-promo-thumbnail.jpg
python tools/promo_video/build_youtube.py --timeline "$WORK/timeline.json" \
    --out docs/media/promo/youtube-description.md
```

`voices.npz` is a NumPy archive that maps a voice name to its style array, for
example `numpy.savez("voices.npz", af_heart=a, af_sarah=b)`.

Split `--from`/`--to` across several `render.cjs` processes to render in
parallel. `--stills 12.5,150.4` writes preview frames at those times.

## Editing rules

- Keep the simulation banner on every illustrated breach scene.
- Use only module names, actions and limits that exist in the current source
  and documentation. The module wall is checked against the count of 86.
- Do not present simulation or Red Team outcomes as detection coverage.

## README title animation

`intro_title.html` is the looping Angerona title shown at the top of the
repository README, and `build_intro.cjs` renders it to frames:

```sh
node tools/promo_video/build_intro.cjs --out "$WORK/intro"
ffmpeg -framerate 20 -i "$WORK/intro/i%04d.png" -filter_complex \
    "split[a][b];[a]palettegen=max_colors=256:stats_mode=full[p];[b][p]paletteuse=dither=bayer:bayer_scale=5" \
    -plays 0 -f apng -pred mixed assets/angerona-intro.png
```

The README embeds the animated PNG because the documentation check accepts
only PNG images there; `assets/angerona-intro.gif` is the same animation as a
GIF (swap `-plays 0 -f apng -pred mixed` for `-loop 0`). The README poster is
`docs/media/promo/angerona-promo-poster.png` (the thumbnail at 1280x720) and
`angerona-promo-preview.gif` is a short silent cut of the finished MP4.
