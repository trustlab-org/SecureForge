"""
Unit tests for ELKClient direct Elasticsearch indexing fallback and EventBus event_id generation.
"""
import pytest

from bas_engine.core.event_bus import EventBus
from bas_engine.database.connection import Base, engine
from bas_engine.utils.elk_client import ELKClient


class _DummyResponse:
    def __init__(self, status=201, text_body='{"result":"created"}'):
        self.status = status
        self._text = text_body

    async def text(self):
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _RecordingSession:
    def __init__(self, status=201):
        self.closed = False
        self.status = status
        self.calls = []

    def post(self, url, json=None, timeout=None):
        self.calls.append(("POST", url, json))
        return _DummyResponse(status=self.status)

    def put(self, url, json=None, timeout=None):
        self.calls.append(("PUT", url, json))
        return _DummyResponse(status=self.status)

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_elk_client_direct_elasticsearch_fallback(monkeypatch):
    monkeypatch.delenv("LOGSTASH_URL", raising=False)
    monkeypatch.setenv("ELASTICSEARCH_URL", "http://elasticsearch:9200/")

    client = ELKClient()
    rec = _RecordingSession(status=201)
    client.session = rec

    ok_put = await client.push_event(
        "SecureForge BAS",
        {"event_id": "evt-123", "type": "simulation.completed", "payload": {"sim": 1}},
    )
    assert ok_put is True
    assert rec.calls[0][0] == "PUT"
    assert rec.calls[0][1] == "http://elasticsearch:9200/secureforge-bas/_doc/evt-123"
    assert "@timestamp" in rec.calls[0][2]

    ok_post = await client.push_event("secureforge-bas", {"type": "ping"})
    assert ok_post is True
    assert rec.calls[1][0] == "POST"
    assert rec.calls[1][1] == "http://elasticsearch:9200/secureforge-bas/_doc"


@pytest.mark.asyncio
async def test_elk_client_prefers_logstash_when_configured(monkeypatch):
    monkeypatch.setenv("LOGSTASH_URL", "http://logstash:5044")
    monkeypatch.setenv("ELASTICSEARCH_URL", "http://elasticsearch:9200")

    client = ELKClient()
    rec = _RecordingSession(status=200)
    client.session = rec

    ok = await client.push_event("secureforge-bas", {"event_id": "evt-999", "type": "test"})
    assert ok is True
    assert rec.calls == [("POST", "http://logstash:5044", rec.calls[0][2])]


def test_elk_client_defaults_to_k8s_logstash_when_unconfigured(monkeypatch):
    monkeypatch.delenv("LOGSTASH_URL", raising=False)
    monkeypatch.delenv("ELASTICSEARCH_URL", raising=False)
    client = ELKClient()
    assert client.logstash_url == "http://logstash.secureforge.svc.cluster.local:5044"


@pytest.mark.asyncio
async def test_event_bus_assigns_unique_event_ids():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    bus = EventBus()
    await bus.publish("test.event", {"ok": True})
    await bus.publish("test.event", {"ok": True})
    history = bus.get_history(limit=2)
    assert len(history) == 2
    assert history[0]["event_id"] != history[1]["event_id"]
    assert history[0]["timestamp"]

    # Aware ISO strings must normalize to naive UTC datetime for asyncpg TIMESTAMP WITHOUT TIME ZONE
    await bus.repo.save_event("test.aware", {"ok": True}, "2026-12-10T14:45:07.467586+00:00")
    await bus.repo.save_event("test.zulu", {"ok": True}, "2026-12-10T14:45:08Z")
    stored = await bus.repo.list_events(limit=10)
    assert all(ev.timestamp.tzinfo is None for ev in stored if ev.timestamp is not None)
