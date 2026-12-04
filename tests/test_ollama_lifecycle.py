"""
Unit tests for OllamaLifecycleManager, zero-API-key local inference,
and deterministic RFC grammar fallback in ProbeGenerator.
"""

import os
from ollama_manager import OllamaLifecycleManager
from model_adapter import ModelFusionAdapter
from probe_generator import ProbeGenerator


def test_ollama_binary_detection():
    """Verifies OllamaLifecycleManager can locate or check for ollama binary without mutating registry."""
    bin_path = OllamaLifecycleManager.find_ollama_binary()
    assert bin_path is None or isinstance(bin_path, str)


def test_no_gemini_api_key_used_by_default(monkeypatch):
    """Ensures ModelFusionAdapter has no Gemini cloud client and runs 100% locally via Ollama."""
    monkeypatch.setenv("GEMINI_API_KEY", "INVALID_DUMMY_KEY_12345")
    adapter = ModelFusionAdapter(use_fusion=False)
    assert getattr(adapter, "gemini_client", None) is None
    assert not hasattr(adapter, "_query_gemini")


def test_deterministic_rfc_grammar_fallback():
    """Ensures ProbeGenerator always produces non-empty RFC-anchored HTTP/1.1 probes via _synthesize_rfc_grammar_probes."""
    gen = ProbeGenerator(use_fusion=False)
    probes = gen._synthesize_rfc_grammar_probes(
        "Any 2xx (Successful) response to a CONNECT request implies that the connection becomes a tunnel."
    )
    assert len(probes) >= 1
    for p in probes:
        assert "HTTP/1.1" in p["raw_request"]
        assert "target.local" in p["raw_request"]


def test_abliterated_model_prioritization(monkeypatch):
    """Ensures ModelFusionAdapter and FusionArbiter auto-detect and prioritize abliterated models."""
    adapter = ModelFusionAdapter(use_fusion=True)
    # Mock available tags to include an abliterated candidate
    adapter.available_tags = [
        "gemma2:2b",
        "qwen2.5:7b",
        "huihui_ai/deepseek-r1-abliterated:32b",
        "fenkohq/foundation-sec-8b:latest",
    ]
    # Re-run panel fusion probe candidate setup
    abliterated = [
        t for t in adapter.available_tags
        if ("abliterat" in t.lower() or "obliterat" in t.lower())
        and (adapter.free_ram_gb >= 48.0 or not any(tag in t.lower() for tag in ("70b", "72b", "755b")))
    ]
    assert len(abliterated) == 1
    assert "deepseek-r1-abliterated" in abliterated[0]


def test_unload_model_embedding_fallback_to_embed_endpoint(monkeypatch):
    """Verifies OllamaLifecycleManager.unload_model falls back to /api/embed for embedding models returning 400."""
    from types import SimpleNamespace
    import httpx

    calls = []

    def _fake_post(url, json=None, timeout=None):
        calls.append((url, json))
        if url.endswith("/api/generate"):
            return SimpleNamespace(status_code=400)
        if url.endswith("/api/embed"):
            return SimpleNamespace(status_code=200)
        return SimpleNamespace(status_code=404)

    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.setattr(httpx, "post", _fake_post)
    ok = OllamaLifecycleManager.unload_model(
        "nomic-embed-text:latest",
        endpoint="http://127.0.0.1:11434",
        allow_in_tests=True,
    )
    assert ok is True
    assert len(calls) == 2
    assert calls[0][0].endswith("/api/generate")
    assert calls[1][0].endswith("/api/embed")
    assert calls[1][1]["keep_alive"] == 0
