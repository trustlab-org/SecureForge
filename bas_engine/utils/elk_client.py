import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

import aiohttp

logger = logging.getLogger("secureforge.elk")

_DEFAULT_K8S_LOGSTASH_URL = "http://logstash.secureforge.svc.cluster.local:5044"
_SAFE_INDEX_RE = re.compile(r"[^a-z0-9._-]+")
_SAFE_DOC_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")


def elasticsearch_auth_headers() -> dict:
    """Authorization header for direct Elasticsearch requests, empty when no API key is set."""
    api_key = os.getenv("ELASTICSEARCH_API_KEY", "").strip()
    return {"Authorization": f"ApiKey {api_key}"} if api_key else {}


class ELKClient:
    """Async telemetry client routing events to Logstash or directly to Elasticsearch."""

    def __init__(self):
        self.logstash_url = os.getenv("LOGSTASH_URL", "").strip()
        self.elasticsearch_url = os.getenv("ELASTICSEARCH_URL", "").strip().rstrip("/")
        # Preserve the Kubernetes Logstash default when no ES endpoint is configured
        if not self.logstash_url and not self.elasticsearch_url:
            self.logstash_url = _DEFAULT_K8S_LOGSTASH_URL
        self.elasticsearch_headers = elasticsearch_auth_headers()
        self.session: Optional[aiohttp.ClientSession] = None

    @staticmethod
    def _normalize_index(index: str) -> str:
        cleaned = _SAFE_INDEX_RE.sub("-", (index or "secureforge-bas").strip().lower()).strip("-.")
        return cleaned or "secureforge-bas"

    @staticmethod
    def _serialize_event(index: str, payload: dict) -> dict:
        raw_event = {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "_index_target": index,
            **(payload or {}),
        }
        return json.loads(json.dumps(raw_event, default=str))

    async def connect(self):
        if self.session is None or self.session.closed:
            self.session = aiohttp.ClientSession()
        target = self.logstash_url or self.elasticsearch_url
        mode = "Logstash" if self.logstash_url else "Direct Elasticsearch"
        logger.info(f"ELK Client initialized ({mode}). Target: {target}")

    async def close(self):
        if self.session and not self.session.closed:
            await self.session.close()

    async def push_event(self, index: str, payload: dict) -> bool:
        if not self.session or self.session.closed:
            return False

        event = self._serialize_event(index, payload)
        timeout = aiohttp.ClientTimeout(total=5)

        if self.logstash_url:
            try:
                async with self.session.post(self.logstash_url, json=event, timeout=timeout) as resp:
                    if resp.status in (200, 201, 202):
                        return True
                    logger.warning(f"Failed to push to Logstash ({resp.status})")
                    return False
            except Exception as e:
                logger.debug(f"ELK push via Logstash failed: {e}")
                return False

        if self.elasticsearch_url:
            clean_index = self._normalize_index(index)
            doc_id = payload.get("event_id") if isinstance(payload, dict) else None
            try:
                if doc_id and _SAFE_DOC_ID_RE.match(str(doc_id)):
                    url = f"{self.elasticsearch_url}/{clean_index}/_doc/{quote(str(doc_id), safe='')}"
                    async with self.session.put(
                        url, json=event, headers=self.elasticsearch_headers, timeout=timeout
                    ) as resp:
                        if resp.status in (200, 201, 202):
                            return True
                        body = await resp.text()
                        logger.warning(f"Elasticsearch index error ({resp.status}): {body[:200]}")
                        return False
                url = f"{self.elasticsearch_url}/{clean_index}/_doc"
                async with self.session.post(
                    url, json=event, headers=self.elasticsearch_headers, timeout=timeout
                ) as resp:
                    if resp.status in (200, 201, 202):
                        return True
                    body = await resp.text()
                    logger.warning(f"Elasticsearch index error ({resp.status}): {body[:200]}")
                    return False
            except Exception as e:
                logger.warning(f"Elasticsearch direct indexing failed ({self.elasticsearch_url}): {e}")
                return False

        return False
