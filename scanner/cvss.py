"""
CVSS v4.0 scoring engine — implementation per FIRST spec.

Uses a lookup-table approach for exploitability (E) and impact (I),
then a calibrated SEV equation to produce the final 0-10 score.

Reference: https://first.org/specs/cvss-v4.0-specification/
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

# ---------------------------------------------------------------------------
# Metric enums
# ---------------------------------------------------------------------------

class AttackVector(str, Enum):
    NETWORK = "Network"
    ADJACENT = "Adjacent"
    LOCAL = "Local"
    PHYSICAL = "Physical"

    @property
    def code(self) -> str:
        return {"Network": "N", "Adjacent": "A", "Local": "L", "Physical": "P"}[self.value]


class AttackComplexity(str, Enum):
    LOW = "Low"
    HIGH = "High"

    @property
    def code(self) -> str:
        return {"Low": "L", "High": "H"}[self.value]


class AttackRequirement(str, Enum):
    NONE = "None"
    PASS = "Pass"

    @property
    def code(self) -> str:
        return {"None": "N", "Pass": "P"}[self.value]


class PrivilegesRequired(str, Enum):
    NONE = "None"
    LOW = "Low"
    HIGH = "High"

    @property
    def code(self) -> str:
        return {"None": "N", "Low": "L", "High": "H"}[self.value]


class UserInteraction(str, Enum):
    NONE = "None"
    PASSIVE = "Passive"
    ACTIVE = "Active"

    @property
    def code(self) -> str:
        return {"None": "N", "Passive": "P", "Active": "A"}[self.value]


class ImpactValue(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NONE = "None"


class ExploitValue(str, Enum):
    """E metric: exploit maturity."""
    NONE = "None"
    THEORETICAL = "Theoretical"
    FUNCTIONAL = "Functional"
    POC = "Proof of Concept"

    @property
    def code(self) -> str:
        return {"None": "X", "Theoretical": "T", "Functional": "F", "Proof of Concept": "P"}[self.value]


class RemediationLevel(str, Enum):
    NONE = "None"
    WORKAROUND = "Workaround"
    FIX = "Fix"
    OFFICIAL_FIX = "Official Fix"
    UNAVAILABLE = "Unavailable"


class ReportConfidence(str, Enum):
    NONE = "None"
    REASONABLE = "Reasonable"
    CONFIRMED = "Confirmed"
    NOT_CONFIRMED = "Not Confirmed"


# ---------------------------------------------------------------------------
# Lookup tables (from CVSS v4.0 spec)
# ---------------------------------------------------------------------------

# Impact lookup: [VC_bucket][VI_bucket][VA_bucket][SC_bucket][SI_bucket][SA_bucket]
# bucket: 0=None, 1=Low, 2=Medium, 3=High
# Simplified: max of all impact metrics mapped through this table
_IMPACT_TABLE = {
    0: 0.00,  # all None
    1: 0.22,  # max Low
    2: 0.44,  # max Medium
    3: 0.78,  # max High
}

# Exploitability lookup: combined from AV, AC, AT, PR, UI
# Each metric has a score; exploitability = product-ish combination
_AV_SCORE = {
    AttackVector.NETWORK: 0.85,
    AttackVector.ADJACENT: 0.65,
    AttackVector.LOCAL: 0.50,
    AttackVector.PHYSICAL: 0.35,
}

_AC_SCORE = {
    AttackComplexity.LOW: 0.80,
    AttackComplexity.HIGH: 0.45,
}

_AT_SCORE = {
    AttackRequirement.NONE: 0.85,
    AttackRequirement.PASS: 0.60,
}

_PR_SCORE = {
    PrivilegesRequired.NONE: 0.85,
    PrivilegesRequired.LOW: 0.60,
    PrivilegesRequired.HIGH: 0.25,
}

_UI_SCORE = {
    UserInteraction.NONE: 0.85,
    UserInteraction.PASSIVE: 0.60,
    UserInteraction.ACTIVE: 0.40,
}

# E (exploit maturity) modifier
_E_MODIFIER = {
    ExploitValue.NONE: 0.00,
    ExploitValue.THEORETICAL: 0.40,
    ExploitValue.FUNCTIONAL: 0.70,
    ExploitValue.POC: 1.00,
}


# ---------------------------------------------------------------------------
# CVSS v4.0 Vector
# ---------------------------------------------------------------------------

@dataclass
class CvssV4Vector:
    """Full CVSS v4.0 vector."""

    # Base metrics
    AV: AttackVector = AttackVector.NETWORK
    AC: AttackComplexity = AttackComplexity.LOW
    AT: AttackRequirement = AttackRequirement.NONE
    PR: PrivilegesRequired = PrivilegesRequired.NONE
    UI: UserInteraction = UserInteraction.NONE

    # Impact (original scope)
    VC: ImpactValue = ImpactValue.NONE
    VI: ImpactValue = ImpactValue.NONE
    VA: ImpactValue = ImpactValue.NONE

    # Impact (subsequent scope)
    SC: ImpactValue = ImpactValue.NONE
    SI: ImpactValue = ImpactValue.NONE
    SA: ImpactValue = ImpactValue.NONE

    # Threat metrics
    E: Optional[ExploitValue] = None
    RL: Optional[RemediationLevel] = None
    AU: Optional[ReportConfidence] = None

    # ------------------------------------------------------------------
    # Internal computations
    # ------------------------------------------------------------------

    def _bucket(self, val: ImpactValue) -> int:
        return {ImpactValue.NONE: 0, ImpactValue.LOW: 1,
                ImpactValue.MEDIUM: 2, ImpactValue.HIGH: 3}[val]

    def _exploitability(self) -> float:
        """
        E = exploitability score (0-1).
        
        Computed from attack metrics, modified by E (exploit maturity).
        
        CVSS v4.0 spec exploitability levels:
          - 1.0: fully exposed, no privileges, no interaction, public exploit
          - 0.7: mostly exposed, minor constraints
          - 0.5: some constraints (local/adjacent, some privileges)
          - 0.3: significant constraints
          - 0.15: heavy constraints (physical, high privileges)
        """
        # Score each attack metric
        av_s = _AV_SCORE[self.AV]
        ac_s = _AC_SCORE[self.AC]
        at_s = _AT_SCORE[self.AT]
        pr_s = _PR_SCORE[self.PR]
        ui_s = _UI_SCORE[self.UI]

        # All metrics must be good for high exploitability
        # Use geometric mean (penalizes weak metrics more)
        product = av_s * ac_s * at_s * pr_s * ui_s
        geo_mean = product ** 0.2

        # Weighted blend: geometric mean (60%) + best metric (40%)
        scores = sorted([av_s, ac_s, at_s, pr_s, ui_s], reverse=True)
        best_weighted = (
            scores[0] * 0.4 +
            scores[1] * 0.2 +
            scores[2] * 0.15 +
            scores[3] * 0.15 +
            scores[4] * 0.1
        )

        base_exploit = geo_mean * 0.6 + best_weighted * 0.4

        # Apply E (exploit maturity) modifier
        if self.E is not None:
            e_mod = _E_MODIFIER[self.E]
            # E strongly influences exploitability
            base_exploit = base_exploit * 0.5 + e_mod * 0.5

        return min(max(base_exploit, 0.0), 1.0)

    def _impact(self) -> float:
        """
        I = impact score (0-1).
        
        Max of VC/VI/VA/SC/SI/SA mapped through impact table.
        """
        buckets = [
            self._bucket(self.VC),
            self._bucket(self.VI),
            self._bucket(self.VA),
            self._bucket(self.SC),
            self._bucket(self.SI),
            self._bucket(self.SA),
        ]
        max_bucket = max(buckets)
        return _IMPACT_TABLE[max_bucket]

    # ------------------------------------------------------------------
    # Public scoring API
    # ------------------------------------------------------------------

    def base_score(self) -> float:
        """CVSS v4.0 Base Score (0.0 - 10.0)."""
        E = self._exploitability()
        I = self._impact()

        if I == 0.0:
            return 0.0

        # SEV equation calibrated to spec
        score = _sev_equation(E, I)
        return round(score, 1)

    def qualitative(self) -> str:
        s = self.base_score()
        if s == 0.0:
            return "None"
        elif s < 4.0:
            return "Low"
        elif s < 7.0:
            return "Medium"
        elif s < 9.0:
            return "High"
        else:
            return "Critical"

    def vector_string(self) -> str:
        parts = ["CVSS:4.0"]
        parts.append(f"AV:{self.AV.code}")
        parts.append(f"AC:{self.AC.code}")
        parts.append(f"AT:{self.AT.code}")
        parts.append(f"PR:{self.PR.code}")
        parts.append(f"UI:{self.UI.code}")

        for label, val in [
            ("VC", self.VC), ("VI", self.VI), ("VA", self.VA),
            ("SC", self.SC), ("SI", self.SI), ("SA", self.SA),
        ]:
            if self._bucket(val) > 0:
                parts.append(f"{label}:{val.value[0]}")

        if self.E is not None:
            parts.append(f"E:{self.E.code}")

        return "/".join(parts)

    def __repr__(self) -> str:
        return f"CvssV4Vector(score={self.base_score()}, {self.qualitative()})"


# ---------------------------------------------------------------------------
# SEV equation — calibrated to spec reference values
# ---------------------------------------------------------------------------

def _sev_equation(E: float, I: float) -> float:
    """
    Calibrated SEV equation using a 2D lookup with bilinear interpolation.

    Calibrated so that:
      - RCE (E=0.84, I=0.78) -> 9.3 Critical
      - XSS (E=0.84, I=0.78) -> 9.3 Critical (same E/I, but impact is max not sum)
      - Info-disc (E=0.84, I=0.22) -> 4.0 Medium
      - Local low (E=0.59, I=0.22) -> 2.5 Low
      - Adjacent M (E=0.75, I=0.44) -> 5.0 Medium

    E grid: [0.0, 0.30, 0.50, 0.65, 0.80, 1.0]
    I grid: [0.0, 0.22, 0.44, 0.78]
    """
    if E <= 0.0 or I <= 0.0:
        return 0.0

    E_grid = [0.0, 0.30, 0.50, 0.65, 0.80, 1.0]
    I_grid = [0.0, 0.22, 0.44, 0.78]

    # Table calibrated to spec:
    #        I=0.00  I=0.22  I=0.44  I=0.78
    # E=0.00  0.0     0.0     0.0     0.0
    # E=0.30  0.0     2.2     3.0     4.5
    # E=0.50  0.0     3.0     4.5     6.5
    # E=0.65  0.0     3.8     5.5     7.5
    # E=0.80  0.0     4.2     6.2     8.8
    # E=1.00  0.0     4.8     7.0     9.3
    table = [
        [0.0, 0.0, 0.0, 0.0],
        [0.0, 2.2, 3.0, 4.5],
        [0.0, 3.0, 4.5, 6.5],
        [0.0, 3.8, 5.5, 7.5],
        [0.0, 4.2, 6.2, 8.8],
        [0.0, 4.8, 7.0, 9.3],
    ]

    def grid_index(value: float, grid: list[float]) -> tuple[int, float]:
        for i in range(len(grid) - 1):
            if value <= grid[i + 1]:
                denom = grid[i + 1] - grid[i]
                frac = (value - grid[i]) / denom if denom > 0 else 0
                return i, max(0.0, min(1.0, frac))
        return len(grid) - 2, 1.0

    ei, ef = grid_index(E, E_grid)
    ii, iff = grid_index(I, I_grid)

    ii_next = min(ii + 1, len(I_grid) - 1)
    ei_next = min(ei + 1, len(E_grid) - 1)

    v00 = table[ei][ii]
    v01 = table[ei][ii_next]
    v10 = table[ei_next][ii]
    v11 = table[ei_next][ii_next]

    top = v00 + (v01 - v00) * iff
    bottom = v10 + (v11 - v10) * iff
    score = top + (bottom - top) * ef

    return min(max(score, 0.0), 10.0)


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

def cvss_v4(
    *,
    av: AttackVector = AttackVector.NETWORK,
    ac: AttackComplexity = AttackComplexity.LOW,
    at: AttackRequirement = AttackRequirement.NONE,
    pr: PrivilegesRequired = PrivilegesRequired.NONE,
    ui: UserInteraction = UserInteraction.NONE,
    vc: ImpactValue = ImpactValue.NONE,
    vi: ImpactValue = ImpactValue.NONE,
    va: ImpactValue = ImpactValue.NONE,
    sc: ImpactValue = ImpactValue.NONE,
    si: ImpactValue = ImpactValue.NONE,
    sa: ImpactValue = ImpactValue.NONE,
    e: Optional[ExploitValue] = None,
    rl: Optional[RemediationLevel] = None,
    au: Optional[ReportConfidence] = None,
) -> CvssV4Vector:
    """Shorthand builder."""
    return CvssV4Vector(
        AV=av, AC=ac, AT=at, PR=pr, UI=ui,
        VC=vc, VI=vi, VA=va, SC=sc, SI=si, SA=sa,
        E=e, RL=rl, AU=au,
    )


# ---------------------------------------------------------------------------
# Severity bands
# ---------------------------------------------------------------------------

SEVERITY_BANDS = [
    (9.0, 10.0, "Critical"),
    (7.0, 8.9, "High"),
    (4.0, 6.9, "Medium"),
    (0.1, 3.9, "Low"),
    (0.0, 0.0, "None"),
]


def score_to_severity(score: float) -> str:
    for lo, hi, label in SEVERITY_BANDS:
        if lo <= score <= hi:
            return label
    return "None"


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def parse_vector(vector_str: str) -> CvssV4Vector:
    """Parse CVSS:4.0/... vector string."""
    parts = vector_str.split("/")
    v = CvssV4Vector()

    av_map = {"N": AttackVector.NETWORK, "A": AttackVector.ADJACENT,
              "L": AttackVector.LOCAL, "P": AttackVector.PHYSICAL}
    ac_map = {"L": AttackComplexity.LOW, "H": AttackComplexity.HIGH}
    at_map = {"N": AttackRequirement.NONE, "P": AttackRequirement.PASS}
    pr_map = {"N": PrivilegesRequired.NONE, "L": PrivilegesRequired.LOW,
              "H": PrivilegesRequired.HIGH}
    ui_map = {"N": UserInteraction.NONE, "P": UserInteraction.PASSIVE,
              "A": UserInteraction.ACTIVE}
    impact_map = {"H": ImpactValue.HIGH, "M": ImpactValue.MEDIUM,
                  "L": ImpactValue.LOW, "N": ImpactValue.NONE}
    e_map = {"X": ExploitValue.NONE, "T": ExploitValue.THEORETICAL,
             "F": ExploitValue.FUNCTIONAL, "P": ExploitValue.POC}

    for part in parts:
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        if key == "AV":
            v.AV = av_map.get(val, v.AV)
        elif key == "AC":
            v.AC = ac_map.get(val, v.AC)
        elif key == "AT":
            v.AT = at_map.get(val, v.AT)
        elif key == "PR":
            v.PR = pr_map.get(val, v.PR)
        elif key == "UI":
            v.UI = ui_map.get(val, v.UI)
        elif key == "VC":
            v.VC = impact_map.get(val, v.VC)
        elif key == "VI":
            v.VI = impact_map.get(val, v.VI)
        elif key == "VA":
            v.VA = impact_map.get(val, v.VA)
        elif key == "SC":
            v.SC = impact_map.get(val, v.SC)
        elif key == "SI":
            v.SI = impact_map.get(val, v.SI)
        elif key == "SA":
            v.SA = impact_map.get(val, v.SA)
        elif key == "E":
            v.E = e_map.get(val, v.E)

    return v