"""A one-line, human-readable rendering of a decision trace."""

from __future__ import annotations

from .types import DecisionTrace

__all__ = ["format_trace"]


def format_trace(
    trace: DecisionTrace,
    *,
    multiline: bool = False,
    include_discarded: bool = False,
) -> str:
    lines = [
        f"[govplane] traceId={trace.trace_id} "
        f"sampled={trace.sampled} "
        f"policies={trace.summary.policies_seen} "
        f"rules={trace.summary.rules_seen} "
        f"matched={trace.summary.matched}"
    ]

    if trace.winner is not None:
        lines.append(
            f"winner → policy={trace.winner.policy_key} "
            f"rule={trace.winner.rule_id} "
            f"effect={trace.winner.effect_type} "
            f"priority={trace.winner.priority}"
        )
    else:
        lines.append("winner → none (default decision)")

    if include_discarded and trace.rules is not None:
        discarded = [rule for rule in trace.rules if not rule.matched]
        if discarded:
            lines.append("discarded rules:")
            lines.extend(
                f"- policy={rule.policy_key} "
                f"rule={rule.rule_id} "
                f"effect={rule.effect_type or '?'} "
                f"reason={rule.discarded_reason}"
                for rule in discarded
            )

    return "\n".join(lines) if multiline else " | ".join(lines)
