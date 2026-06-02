"""CrewAI agent definitions — Phase 5."""

from __future__ import annotations

from typing import Any

from crewai.agent import Agent

from app.agent_settings.models import CrewAgentConfigBundle
from app.agents.llm_factory import build_llm_for_agent
from app.config import Settings


def _clamp_iter(n: int) -> int:
    return max(8, min(55, int(n)))


def build_vulnwatch_agents(
    settings: Settings,
    tools_by_role: dict[str, list[Any]],
    bundle: CrewAgentConfigBundle,
) -> tuple[Agent, Agent, Agent, Agent]:
    """Four sequential agents: scanner, classifier, policy, remediation — personas from `bundle`."""
    sc = bundle.scanner
    cl = bundle.classifier
    po = bundle.policy
    re = bundle.remediation

    scanner = Agent(
        role=sc.title,
        goal=sc.goal,
        backstory=sc.backstory,
        tools=tools_by_role["scanner"],
        llm=build_llm_for_agent("scanner", settings, temperature=sc.temperature),
        verbose=sc.verbose,
        max_iter=_clamp_iter(sc.max_iter),
        allow_delegation=sc.allow_delegation,
    )

    classifier = Agent(
        role=cl.title,
        goal=cl.goal,
        backstory=cl.backstory,
        tools=tools_by_role["classifier"],
        llm=build_llm_for_agent("classifier", settings, temperature=cl.temperature),
        verbose=cl.verbose,
        max_iter=_clamp_iter(cl.max_iter),
        allow_delegation=cl.allow_delegation,
    )

    policy_agent = Agent(
        role=po.title,
        goal=po.goal,
        backstory=po.backstory,
        tools=tools_by_role["policy"],
        llm=build_llm_for_agent("policy", settings, temperature=po.temperature),
        verbose=po.verbose,
        max_iter=_clamp_iter(po.max_iter),
        allow_delegation=po.allow_delegation,
    )

    remediation = Agent(
        role=re.title,
        goal=re.goal,
        backstory=re.backstory,
        tools=tools_by_role["remediation"],
        llm=build_llm_for_agent("remediation", settings, temperature=re.temperature),
        verbose=re.verbose,
        max_iter=_clamp_iter(re.max_iter),
        allow_delegation=re.allow_delegation,
    )

    return scanner, classifier, policy_agent, remediation
