"""The shared availability value must track every declaration input exactly."""
from angerona.core.platforms import availability_for


class _Module:
    supported_platforms = ("windows",)
    capability_mode = "detect"
    platform_requirements = ("a",)


def test_identical_declarations_share_one_frozen_result():
    assert availability_for(_Module(), "windows") is availability_for(_Module(), "win32")


def test_every_input_change_is_reflected_immediately():
    module = _Module()
    assert not availability_for(module, "linux").available
    module.supported_platforms = ("linux",)
    assert availability_for(module, "linux").available
    module.capability_mode = "respond"
    assert availability_for(module, "linux").mode == "respond"
    module.platform_requirements = ("b",)
    assert availability_for(module, "linux").requirements == ("b",)


def test_mutable_declarations_are_never_cached():
    module = _Module()
    module.supported_platforms = ["windows"]
    module.platform_requirements = ["a"]
    first = availability_for(module, "linux")
    module.supported_platforms.append("linux")
    module.platform_requirements.append("b")
    second = availability_for(module, "linux")
    assert not first.available and second.available
    assert second.requirements == ("a", "b")
