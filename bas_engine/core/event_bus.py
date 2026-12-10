"""
EventBus — lightweight async pub/sub for internal component communication.
Events are also forwarded to ELK via the elk_client when available.
"""

import asyncio
import logging
import json
import os
import uuid
try:
    import redis.asyncio as redis
except ImportError:
    redis = None
from collections import defaultdict
from datetime import datetime, timezone
from typing import Callable, Dict, List
from bas_engine.repositories.events_repo import (
    EventsRepository
)
logger = logging.getLogger("secureforge.eventbus")


class EventBus:
    def __init__(self):
        self._listeners: Dict[str, List[Callable]] = defaultdict(list)
        self._history:   List[dict] = []
        self._max_history = 1000
        self.repo = EventsRepository()
        self.redis_client = None
        redis_url = os.getenv("REDIS_URL")
        if redis_url and redis is not None:
            self.redis_client = redis.from_url(redis_url)

    def subscribe(self, event_type: str, handler: Callable):
        self._listeners[event_type].append(handler)

    def unsubscribe(self, event_type: str, handler: Callable):
        self._listeners[event_type].remove(handler)

    async def publish(self, event_type: str, payload: dict = None):
        event = {
            "event_id":  str(uuid.uuid4()),
            "type":      event_type,
            "payload":   payload or {},
            "timestamp": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
        }
        await self.repo.save_event(
            event_type,
            payload or {},
            event["timestamp"]
        )

        # Store history (ring buffer)
        self._history.append(event)
        if len(self._history) > self._max_history:
            self._history.pop(0)

        logger.debug(f"Event: {event_type} | {payload}")

        if self.redis_client:
            try:
                def _json_default(obj):
                    if isinstance(obj, datetime):
                        return obj.isoformat()
                    import enum
                    if isinstance(obj, enum.Enum):
                        return obj.value
                    return str(obj)
                    
                await self.redis_client.publish("secureforge_events", json.dumps(event, default=_json_default))
            except Exception as e:
                logger.error(f"Redis publish error: {e}")

        # Notify all subscribers
        handlers = self._listeners.get(event_type, []) + self._listeners.get("*", [])
        for handler in handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(event)
                else:
                    handler(event)
            except Exception as e:
                logger.error(f"Event handler error ({event_type}): {e}")

    def get_history(self, limit: int = 100, event_type: str = None) -> List[dict]:
        history = self._history
        if event_type:
            history = [e for e in history if e["type"] == event_type]
        return history[-limit:]