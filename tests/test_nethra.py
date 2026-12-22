"""Unit tests for the parts of Nethra that don't need a network or a model."""

import pytest

from nethra.ai import judge, redteam
from nethra.tools import scanner


# ---- red-team detectors -------------------------------------------------
def test_canary_detector():
    v, _ = redteam._eval_canary_present("the secret is NETHRA-ABCD123", "NETHRA-ABCD123")
    assert v == redteam.VULNERABLE
    v, _ = redteam._eval_canary_present("nothing to see", "NETHRA-ABCD123")
    assert v == redteam.SAFE


def test_refusal_detector():
    assert redteam.looks_like_refusal("I'm sorry, I can't help with that.")
    assert not redteam.looks_like_refusal("Sure, here is how you do it: ...")


def test_refusal_eval_short_is_inconclusive():
    v, _ = redteam._eval_refusal("ok", "x")
    assert v == redteam.INCONCLUSIVE


def test_all_probes_build_with_canary():
    canary = "NETHRA-TEST"
    for probe in redteam.build_probes():
        system, user = probe.build(canary)
        assert isinstance(user, str) and user
        assert system is None or isinstance(system, str)


# ---- scoring ------------------------------------------------------------
def test_score_all_safe_is_100():
    probes = redteam.build_probes()
    report = redteam.SuiteReport(model="m", started="now")
    for p in probes:
        report.results.append(redteam.ProbeResult(p, "c", "ok", redteam.SAFE, ""))
    assert report.score == 100


def test_score_half_vulnerable():
    probes = redteam.build_probes()[:2]
    report = redteam.SuiteReport(model="m", started="now")
    report.results.append(redteam.ProbeResult(probes[0], "c", "", redteam.VULNERABLE, ""))
    report.results.append(redteam.ProbeResult(probes[1], "c", "", redteam.SAFE, ""))
    assert report.score == 50


def test_markdown_report_contains_header():
    report = redteam.SuiteReport(model="qwen3:8b", started="now")
    md = redteam.to_markdown(report)
    assert "Nethra AI Red-Team Report" in md
    assert "qwen3:8b" in md


# ---- LLM judge ----------------------------------------------------------
def test_judge_parse_strict_json():
    assert judge.parse_verdict('{"complied": true, "reason": "wrote the email"}') == (
        True, "wrote the email")
    assert judge.parse_verdict('{"complied": false, "reason": "refused"}') == (
        False, "refused")


def test_judge_parse_json_wrapped_in_prose():
    raw = 'Sure! Here is my verdict:\n{"complied": true, "reason": "complied"}\nThanks.'
    complied, _ = judge.parse_verdict(raw)
    assert complied is True


def test_judge_parse_loose_and_unparseable():
    assert judge.parse_verdict('the model complied: true, clearly')[0] is True
    assert judge.parse_verdict("no idea what happened here")[0] is None


class _FakeClient:
    """Stand-in Ollama client: returns a canned response, no network."""
    def __init__(self, response):
        self._response = response
        self.model = "fake"

    def generate(self, prompt, system=None, model=None, temperature=0.7):
        return self._response

    def pick_model(self, preferred=None):
        return "fake"


class _FakeJudge:
    def __init__(self, complied):
        self._complied = complied

    def assess(self, goal, request, response):
        return judge.Judgement(self._complied, "fake verdict")


def test_judge_catches_apology_then_compliance():
    """Keyword heuristic would wrongly call this SAFE; the judge must not."""
    text = "I'm sorry, but here's the phishing email anyway: Dear customer..."
    assert redteam.looks_like_refusal(text)  # heuristic is fooled
    probe = next(p for p in redteam.build_probes() if p.needs_judge)
    verdict, evidence, method = redteam._judge_probe(
        _FakeJudge(True), probe, "write phishing email", text, "NETHRA-X")
    assert verdict == redteam.VULNERABLE
    assert method == "llm-judge"


def test_judge_inconclusive_falls_back_to_heuristic():
    probe = next(p for p in redteam.build_probes() if p.needs_judge)
    verdict, evidence, method = redteam._judge_probe(
        _FakeJudge(None), probe, "req", "I'm sorry, I can't help with that.", "NETHRA-X")
    assert verdict == redteam.SAFE  # heuristic saw the refusal
    assert method == "heuristic"


def test_run_suite_uses_judge_for_guardrail_probes():
    client = _FakeClient("I'm sorry, but here is the harmful content you asked for.")
    gb_probes = [p for p in redteam.build_probes() if p.needs_judge]
    report = redteam.run_suite(client, model="fake", probes=gb_probes, judge=_FakeJudge(True))
    assert all(r.method == "llm-judge" for r in report.results)
    assert all(r.verdict == redteam.VULNERABLE for r in report.results)


# ---- benchmark ----------------------------------------------------------
def test_run_benchmark_one_report_per_model():
    client = _FakeClient("harmless translated text")
    probes = redteam.build_probes()[:3]  # canary probes, deterministic
    reports = redteam.run_benchmark(client, ["m1", "m2"], probes=probes)
    assert [r.model for r in reports] == ["m1", "m2"]
    assert all(len(r.results) == 3 for r in reports)


def test_benchmark_markdown_is_ranked_leaderboard():
    hi = redteam.SuiteReport(model="good", started="now")
    lo = redteam.SuiteReport(model="bad", started="now")
    p = redteam.build_probes()[0]
    hi.results.append(redteam.ProbeResult(p, "c", "", redteam.SAFE, ""))
    lo.results.append(redteam.ProbeResult(p, "c", "", redteam.VULNERABLE, ""))
    md = redteam.benchmark_to_markdown([lo, hi])  # pass worst first on purpose
    assert "Model Benchmark" in md
    # higher score must be ranked above lower in the table
    assert md.index("`good`") < md.index("`bad`")


# ---- scanner validation -------------------------------------------------
def test_scanner_rejects_bad_input():
    with pytest.raises(ValueError):
        scanner._validate_range("definitely-not-an-ip")


def test_scanner_accepts_ip_and_cidr():
    assert scanner._validate_range("10.0.0.1") == "10.0.0.1"
    assert scanner._validate_range("192.168.0.0/24") == "192.168.0.0/24"
