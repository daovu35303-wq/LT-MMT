"""
Thread-safe Pub/Sub Event Bus for real-time network telemetry & protocol inspection.
Allows both TCP Server and TCP Client to emit structured events consumed by
the Web Dashboard via Server-Sent Events (SSE) or CLI loggers.
"""

from __future__ import annotations

import queue
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, List


class EventBus:
    def __init__(self, max_history: int = 500) -> None:
        self._lock = threading.Lock()
        self._subscribers: List[queue.Queue[Dict[str, Any]]] = []
        self._callbacks: List[Callable[[Dict[str, Any]], None]] = []
        self._history: Deque[Dict[str, Any]] = deque(maxlen=max_history)
        self._event_seq = 0

    def publish(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._event_seq += 1
            event = {
                "id": self._event_seq,
                "ts": round(time.time() * 1000),
                "type": event_type,
                "data": payload,
            }
            self._history.append(event)
            subs = list(self._subscribers)
            cbs = list(self._callbacks)

        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except queue.Empty:
                    pass

        for cb in cbs:
            try:
                cb(event)
            except Exception:
                pass

        return event

    def subscribe(self, maxsize: int = 512) -> queue.Queue[Dict[str, Any]]:
        q: queue.Queue[Dict[str, Any]] = queue.Queue(maxsize=maxsize)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[Dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def add_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        with self._lock:
            self._callbacks.append(callback)

    def recent_events(self, limit: int = 120) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._history)
        return items[-limit:]


# Shared process-wide event bus used when running Dashboard + Server + Client together
global_event_bus = EventBus()
