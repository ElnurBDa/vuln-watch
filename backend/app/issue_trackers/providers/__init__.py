"""Provider implementations — one file per tracker."""
from __future__ import annotations

from typing import Any, Awaitable, Callable

from app.issue_trackers.providers.github import (
    create_github_issue,
    get_github_issue_state,
)
from app.issue_trackers.providers.jira import (
    create_jira_issue,
    get_jira_issue_state,
)
from app.issue_trackers.providers.linear import (
    create_linear_issue,
    get_linear_issue_state,
)

ProviderFn = Callable[[dict[str, Any], dict[str, Any]], Awaitable[dict[str, Any]]]
StateFn = Callable[[dict[str, Any], str], Awaitable[dict[str, Any]]]

PROVIDERS: dict[str, ProviderFn] = {
    "github": create_github_issue,
    "jira": create_jira_issue,
    "linear": create_linear_issue,
}

STATE_FETCHERS: dict[str, StateFn] = {
    "github": get_github_issue_state,
    "jira": get_jira_issue_state,
    "linear": get_linear_issue_state,
}
