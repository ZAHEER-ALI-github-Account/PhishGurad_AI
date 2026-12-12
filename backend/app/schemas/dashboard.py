"""Response models for the Overview dashboard and the CIA Triad check (Lab 01)."""

from datetime import datetime

from pydantic import BaseModel


class CheckItem(BaseModel):
    name: str
    ok: bool


class CiaPillar(BaseModel):
    pillar: str
    title: str
    ok: bool
    ms: float
    checks: list[CheckItem]
    detail: str


class CiaResult(BaseModel):
    ok: bool
    pillars: list[CiaPillar]
    checked_at: datetime


class CiaStatus(BaseModel):
    """The most recent CIA check, as recorded in the activity log."""

    ok: bool
    checked_at: datetime


class StatTile(BaseModel):
    key: str
    label: str
    value: int | None   # None = the feature behind this number is not built yet
    hint: str


class ScorePart(BaseModel):
    label: str
    points: int
    max: int
    detail: str


class DayCount(BaseModel):
    date: str          # YYYY-MM-DD (UTC)
    count: int


class RecentItem(BaseModel):
    at: datetime
    section: str
    label: str
    lab_number: int | None


class LabUsage(BaseModel):
    number: int
    title: str
    section: str
    count: int


class Overview(BaseModel):
    tiles: list[StatTile]
    score: int
    score_parts: list[ScorePart]
    activity_7d: list[DayCount]
    recent: list[RecentItem]
    cia: CiaStatus | None
    labs: list[LabUsage]
    labs_used: int
