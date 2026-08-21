"""Tests for RevForge Core High-Level SDK and Scripting API."""

from pathlib import Path

from revforge_core import sdk
from revforge_core.sdk import (
    FlowChart,
    Functions,
    Names,
    Segments,
    Strings,
    get_byte,
    get_dword,
    get_function,
    get_function_name,
    get_function_qty,
    get_segment,
    get_segment_qty,
    open_database,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_sdk_full_lifecycle():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    session = open_database(target)
    assert session.run is not None

    # 1. Test Functions iterator
    func_eas = list(Functions())
    assert len(func_eas) > 0
    assert get_function_qty() == len(func_eas)

    first_ea = func_eas[0]

    # 2. Test get_function
    fn = get_function(first_ea)
    assert fn is not None
    assert fn.start_ea == first_ea
    assert fn.end_ea > fn.start_ea
    assert len(get_function_name(first_ea)) > 0

    # 3. Test Segments
    seg = get_segment(first_ea)
    assert seg is not None
    assert seg.contains(first_ea)
    assert get_segment_qty() > 0
    assert len(list(Segments())) > 0

    # 4. Test Bytes
    b = get_byte(first_ea)
    assert 0 <= b <= 0xFF
    dw = get_dword(first_ea)
    assert dw != sdk.BADADDR

    # 5. Test FlowChart
    fc = FlowChart(fn)
    assert len(fc) > 0
    bb = fc[0]
    assert bb.start_ea >= fn.start_ea

    # 6. Test Strings
    strings = list(Strings())
    assert len(strings) > 0
    assert len(str(strings[0])) > 0

    # 7. Test Names
    names = list(Names())
    assert len(names) > 0
