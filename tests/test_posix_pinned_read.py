"""Read-only custody of inert files used by quarantine and recovery."""
from __future__ import annotations

import os

import pytest

from angerona.modules.adversary_combat import _PinnedFileMove


pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX file descriptors")


def test_duplicate_survives_close_and_keeps_the_original_object(tmp_path):
    source = tmp_path / "evidence"
    source.write_bytes(b"original")
    with _PinnedFileMove(source) as pin:
        fd = pin.duplicate_custody_descriptor()
    try:
        assert not os.get_inheritable(fd)
        source.rename(tmp_path / "held")
        source.write_bytes(b"replacement")
        assert os.read(fd, 100) == b"original"
        with pytest.raises(OSError):
            os.write(fd, b"change")
        with pytest.raises(OSError, match="custody has ended"):
            pin.duplicate_custody_descriptor()
    finally:
        os.close(fd)


@pytest.mark.parametrize("alias", [True, False])
def test_duplicate_refuses_a_new_alias_or_replaced_name(tmp_path, alias):
    source = tmp_path / "evidence"
    source.write_bytes(b"original")
    with _PinnedFileMove(source) as pin:
        if alias:
            os.link(source, tmp_path / "other")
        else:
            source.rename(tmp_path / "other")
            source.write_bytes(b"replacement")
        with pytest.raises(OSError):
            pin.duplicate_custody_descriptor()


def test_duplicate_tracks_the_pinned_destination_after_rename(tmp_path):
    source = tmp_path / "evidence"
    target = tmp_path / "held"
    source.write_bytes(b"original")
    with _PinnedFileMove(source) as pin:
        try:
            pin.rename_to(target)
        except OSError as exc:
            if "renameat2(RENAME_NOREPLACE) is unavailable" in str(exc):
                pytest.skip("requires renameat2")
            raise
        with os.fdopen(pin.duplicate_custody_descriptor(), "rb") as stream:
            assert stream.read() == b"original"
        target.rename(tmp_path / "other")
        target.write_bytes(b"replacement")
        with pytest.raises(OSError):
            pin.duplicate_custody_descriptor()
