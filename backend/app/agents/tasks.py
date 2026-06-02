"""CrewAI task definitions — Phase 5."""

from __future__ import annotations

from crewai.agent import Agent
from crewai.task import Task

from app.agent_settings.models import CrewAgentConfigBundle


def build_vulnwatch_tasks(
    scan_id: str,
    scanner: Agent,
    classifier: Agent,
    policy_agent: Agent,
    remediation: Agent,
    bundle: CrewAgentConfigBundle,
) -> tuple[Task, Task, Task, Task]:
    sid = scan_id
    bs, bc, bp, br = bundle.scanner, bundle.classifier, bundle.policy, bundle.remediation

    t_scanner = Task(
        description=bs.task_description.format(scan_id=sid),
        expected_output=bs.task_expected_output,
        agent=scanner,
    )

    t_classify = Task(
        description=bc.task_description.format(scan_id=sid),
        expected_output=bc.task_expected_output,
        agent=classifier,
        context=[t_scanner],
    )

    t_policy = Task(
        description=bp.task_description.format(scan_id=sid),
        expected_output=bp.task_expected_output,
        agent=policy_agent,
        context=[t_classify],
    )

    t_remediate = Task(
        description=br.task_description.format(scan_id=sid),
        expected_output=br.task_expected_output,
        agent=remediation,
        context=[t_policy],
    )

    return t_scanner, t_classify, t_policy, t_remediate
