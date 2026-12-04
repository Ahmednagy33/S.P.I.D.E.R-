from app.evaluation import run_benchmark


def test_tools_only_vs_ai_assisted_benchmark():
    res = run_benchmark(use_live_ollama_if_up=False)
    to = res["runs"]["tools_only"]
    ai = res["runs"]["ai_assisted"]

    # Tools-only spends 0 LLM calls; AI-assisted spends > 0 within the 100-call budget
    assert to["llm_calls"] == 0
    assert 0 < ai["llm_calls"] <= 100

    # Both achieve 1.0 recall on labeled vulnerable SAST & DAST benchmark cases
    assert to["sast"]["recall"] == 1.0 and ai["sast"]["recall"] == 1.0
    assert to["dast"]["recall"] == 1.0 and ai["dast"]["recall"] == 1.0

    # DAST deterministic control rejects the safe documentation 'Traceback' false-positive trap in both modes
    assert to["dast"]["precision"] == 1.0 and ai["dast"]["precision"] == 1.0

    # SAST contextual AI review rejects the constant literal eval('1 + 1') trap, improving SAST precision
    assert to["sast"]["fp"] == 1
    assert ai["sast"]["fp"] == 0 and ai["sast"]["precision"] == 1.0
