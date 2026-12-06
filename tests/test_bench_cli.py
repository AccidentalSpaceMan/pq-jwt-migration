"""Smoke tests for the benchmark, the chart and the command line (fast settings only)."""

import json
import xml.etree.ElementTree as ET

import pytest

from pqjwt import __main__ as cli
from pqjwt import bench
from pqjwt.chart import render


@pytest.fixture(scope="module")
def quick_result() -> bench.BenchResult:
    return bench.run(iterations=2, repeats=1, keygen_iterations=1)


def test_sizes_match_fips_204(quick_result):
    sizes = quick_result.sizes
    assert sizes["ML-DSA-44"]["public_key"] == 1312 and sizes["ML-DSA-44"]["signature"] == 2420
    assert sizes["ML-DSA-65"]["public_key"] == 1952 and sizes["ML-DSA-65"]["signature"] == 3309
    assert sizes["ML-DSA-87"]["public_key"] == 2592 and sizes["ML-DSA-87"]["signature"] == 4627
    assert sizes["ES256"]["signature"] == 64 and sizes["RS256"]["signature"] == 256
    assert sizes["Hybrid"]["signature"] == 64 + 2420


def test_cookie_limit_finding(quick_result):
    over = {name for name in bench.SCHEMES if quick_result.sizes[name]["token"] > bench.COOKIE_LIMIT}
    assert over == {"ML-DSA-65", "ML-DSA-87"}


def test_every_scheme_timed(quick_result):
    for name in bench.SCHEMES:
        assert set(quick_result.microseconds[name]) == set(bench.OPERATIONS)
        assert all(v > 0 for v in quick_result.microseconds[name].values())


def test_json_round_trip(quick_result):
    again = bench.BenchResult.from_json(quick_result.to_json())
    assert again == quick_result


def test_table_flags_cookie_limit(quick_result):
    table = bench.format_table(quick_result)
    assert table.count("> cookie limit") == 2
    assert "ES256 + ML-DSA-44" in table


def test_chart_is_valid_svg(quick_result):
    svg = render(quick_result)
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert svg.count('class="bar ') == 3 * len(bench.SCHEMES)  # one bar per scheme per panel
    assert "cookie limit 4,096 B" in svg


def test_cli_demo(capsys):
    assert cli.main(["demo"]) == 0
    out = capsys.readouterr().out
    assert out.count("verified sub=alice") == 3
    assert out.count("-> rejected") == 2
    assert "ACCEPTED" not in out


def test_cli_bench_quick(tmp_path, capsys):
    out_json, out_svg = tmp_path / "r.json", tmp_path / "c.svg"
    assert cli.main(["bench", "--quick", "--json", str(out_json), "--svg", str(out_svg)]) == 0
    assert "ML-DSA-44" in capsys.readouterr().out
    assert set(json.loads(out_json.read_text())["sizes"]) == set(bench.SCHEMES)
    ET.fromstring(out_svg.read_text())
