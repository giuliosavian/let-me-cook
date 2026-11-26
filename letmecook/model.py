"""Shared data structures and the public estimate formulas."""

from dataclasses import dataclass, field
from typing import List, Tuple

# Category order used in every report.
CATEGORIES = [
    "aliases",
    "functions",
    "navigation",
    "shell",
    "downloads",
    "git",
    "credentials",
    "ssh",
    "system",
]

CATEGORY_LABELS = {
    "aliases": "Shell aliases",
    "functions": "Shell functions (repeated sequences)",
    "navigation": "Directory jumping",
    "shell": "Shell setup (virtualenvs, history)",
    "downloads": "Downloads folder",
    "git": "Git",
    "credentials": "Credentials in shell history",
    "ssh": "SSH keys",
    "system": "System security",
}

# --- Estimate parameters (public, documented in README) -------------------
# Typing speed range in characters per minute. Faster typing -> smaller saving,
# so the LOW end of every estimate uses the HIGH speed.
TYPING_CPM = (200.0, 300.0)
# Fixed cost of one `cd` replaced by a zoxide jump, in seconds.
CD_SECONDS = (2.0, 5.0)
# Downloads: assumed searches per month in a cluttered folder and extra
# seconds lost per search. Explicit assumption, not a measurement.
DL_SEARCHES_PER_MONTH = (2.0, 6.0)
DL_EXTRA_SECONDS = (10.0, 30.0)
DAYS_PER_MONTH = 30.0


def per_month(count, period_days):
    """Repetitions per month, given `count` repetitions in `period_days` days."""
    if period_days <= 0:
        return 0.0
    return count * DAYS_PER_MONTH / period_days


def typing_minutes(reps_per_month, chars_saved):
    """saving = reps/month x (chars saved / typing speed), as (min, max) minutes."""
    slow, fast = TYPING_CPM
    if chars_saved <= 0 or reps_per_month <= 0:
        return (0.0, 0.0)
    return (reps_per_month * chars_saved / fast, reps_per_month * chars_saved / slow)


def cd_minutes(reps_per_month):
    """Fixed cost per `cd` replaced: reps/month x (2..5 s) / 60, in minutes."""
    lo, hi = CD_SECONDS
    return (reps_per_month * lo / 60.0, reps_per_month * hi / 60.0)


def downloads_minutes():
    """Assumed search time in a cluttered Downloads folder, in minutes/month."""
    return (
        DL_SEARCHES_PER_MONTH[0] * DL_EXTRA_SECONDS[0] / 60.0,
        DL_SEARCHES_PER_MONTH[1] * DL_EXTRA_SECONDS[1] / 60.0,
    )


@dataclass
class Advice:
    category: str
    title: str
    problem: str
    tool: str
    apply: List[str]
    remove: List[str]
    minutes: Tuple[float, float] = (0.0, 0.0)
    details: List[str] = field(default_factory=list)
    security: bool = False


@dataclass
class Results:
    advices: List[Advice] = field(default_factory=list)
    sources: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    downloads: dict = field(default_factory=dict)
    git: dict = field(default_factory=dict)
    ssh_keys: list = field(default_factory=list)
    system: dict = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    params: dict = field(default_factory=dict)
    elapsed: float = 0.0

    def total_minutes(self):
        lo = sum(a.minutes[0] for a in self.advices)
        hi = sum(a.minutes[1] for a in self.advices)
        return (lo, hi)

    def counts(self):
        out = {c: 0 for c in CATEGORIES}
        for a in self.advices:
            out[a.category] = out.get(a.category, 0) + 1
        return out
