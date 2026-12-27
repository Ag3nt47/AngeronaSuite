"""Prepare the frozen Windows speech model independently of operator data."""
from pathlib import Path
from tempfile import TemporaryDirectory

from angerona.connectors.voice import _prepare_verified_model


def stage_model(destination: Path) -> Path:
    """Never package a model from a previous build, installation or cache."""
    destination.mkdir(parents=True, exist_ok=False)
    with TemporaryDirectory(dir=destination) as scratch:
        root = Path(scratch)
        model = _prepare_verified_model(root / "download.zip", root / "unpacked")
        target = destination / "models" / "vosk" / model.name
        target.parent.mkdir(parents=True)
        model.rename(target)
    return target


if __name__ == "__main__":
    print(stage_model(Path(__file__).resolve().parents[1] / "build" / "bundled-runtime"))
