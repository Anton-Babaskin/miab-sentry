from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Optional

from pydantic import BaseModel, Field

ACTION_TTL_SECONDS = 60

_PENDING: dict[str, "PendingAction"] = {}


class PendingAction(BaseModel):
    action_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    action_type: str
    params: dict = Field(default_factory=dict)
    requester_id: int
    host: str
    expires_at: datetime = Field(
        default_factory=lambda: datetime.utcnow() + timedelta(seconds=ACTION_TTL_SECONDS)
    )

    def is_expired(self) -> bool:
        return datetime.utcnow() > self.expires_at


def register(action: PendingAction) -> PendingAction:
    _PENDING[action.action_id] = action
    return action


def get_pending(action_id: str) -> Optional[PendingAction]:
    action = _PENDING.get(action_id)
    if action is None:
        return None
    if action.is_expired():
        _PENDING.pop(action_id, None)
        return None
    return action


def consume_pending(action_id: str) -> Optional[PendingAction]:
    action = get_pending(action_id)
    if action:
        _PENDING.pop(action_id, None)
    return action


def create_pending(
    action_type: str,
    params: dict,
    requester_id: int,
    host: str,
) -> PendingAction:
    action = PendingAction(
        action_type=action_type,
        params=params,
        requester_id=requester_id,
        host=host,
    )
    return register(action)
