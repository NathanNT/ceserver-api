import pytest

from ceserver_api import ModuleInfo
from ceserver_api.addresses import AddressError, AddressExpression, Modules


@pytest.mark.parametrize("text, module, offset, offsets, canonical", [
    ("0x1234", None, 0x1234, (), "0x1234"),
    ("libgame.so", "libgame.so", 0, (), "libgame.so"),
    ("libgame.so + 0x10", "libgame.so", 16, (), "libgame.so+0x10"),
    ("libgame.so-16", "libgame.so", -16, (), "libgame.so-0x10"),
    ("[[libstdc++.so.6+0x10]+0x8]+0x4", "libstdc++.so.6", 16, (8, 4), "[[libstdc++.so.6+0x10]+0x8]+0x4"),
    ("[ [game]-8 ]", "game", 0, (-8, 0), "[[game]-0x8]"),
    ("[0x5000]+0x20", None, 0x5000, (32,), "[0x5000]+0x20"),
    ("ld-linux-x86-64.so.2+0x1", "ld-linux-x86-64.so.2", 1, (), "ld-linux-x86-64.so.2+0x1"),
    ("My Game.exe+0x5", "My Game.exe", 5, (), "My Game.exe+0x5"),
])
def test_text_form(text, module, offset, offsets, canonical):
    parsed = AddressExpression.parse(text)
    assert parsed == AddressExpression(module, offset, offsets)
    assert str(parsed) == canonical and AddressExpression.parse(canonical) == parsed


def test_module_names_that_look_like_a_subtraction():
    odd = AddressExpression("plugin-2", 0)
    assert str(odd) == "plugin-2+0x0" and AddressExpression.parse(str(odd)) == odd


@pytest.mark.parametrize("text", ["", "   ", "400000", "7f0a", "[game", "game]", "[game]x", "[]+4", "[game+0x1", "a[b]",
                                  "[" * 40 + "game" + "]" * 40, "0x10-0x20", -1, 2 ** 64])
def test_malformed(text):
    with pytest.raises(AddressError):
        AddressExpression.parse(text)


def test_modules():
    modules = Modules([ModuleInfo(0x5000, 0, 0x1000, 0, "b.so", "/lib/b.so"), ModuleInfo(0x1000, 0, 0x2000, 0, "a.so", "/lib/a.so"),
                       ModuleInfo(0x1800, 1, 0x10, 0, "a.so", "/lib/a.so")])
    assert modules.describe(0x1810) == "a.so+0x810" and modules.describe(0x3000) is None
    assert modules.describe(0x5000) == "b.so" and modules.describe(0) is None
    assert modules.base("/lib/a.so") == 0x1000
    with pytest.raises(AddressError):
        modules.base("a")
