"""
AgentFence Python SDK — Fail-Closed AI Agent Security Gateway Client.

Preserves backward compatibility with AgentFence.execute(...) while adding:
- Gateway & database health checks
- Approval status polling & expiration handling
- Structured exception hierarchy (blocked, approval required, expired, auth failed, gateway unavailable)
- Environment-variable API key loading (`from_env`)
- Strict fail-closed enforcement (never executes a tool if gateway is unreachable or unhealthy)
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional


class AgentFenceSecurityError(RuntimeError):
    """Raised when the gateway blocks an operation, rejects credentials, or fails closed."""

    def __init__(self, message: str, status_code: Optional[int] = None, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.details = details or {}


class AgentFenceAuthError(AgentFenceSecurityError):
    """Raised when agent API key verification fails or credentials are revoked."""


class AgentFenceGatewayUnavailableError(AgentFenceSecurityError):
    """Raised when the AgentFence gateway or its database is unavailable (fail-closed)."""


class AgentFenceApprovalRequired(RuntimeError):
    """Raised when human-in-the-loop administrator approval is required."""

    def __init__(
        self,
        message: str,
        approval_id: Optional[str] = None,
        expires_at: Optional[str] = None,
        action_request_id: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.approval_id = approval_id
        self.expires_at = expires_at
        self.action_request_id = action_request_id


class AgentFenceApprovalExpiredError(AgentFenceSecurityError):
    """Raised when a pending approval request expires or is rejected/cancelled."""


class AgentFence:
    def __init__(
        self,
        agent_id: str,
        api_key: str,
        gateway_url: str = "http://localhost:3000",
        timeout_seconds: float = 10.0,
    ) -> None:
        if not agent_id or not api_key:
            raise ValueError(
                "agent_id and api_key are required for fail-closed identity verification."
            )
        self.agent_id = agent_id
        self._api_key = api_key  # Keep private; never print or log raw API key
        self.gateway_url = gateway_url.rstrip("/")
        self.timeout_seconds = float(timeout_seconds)

    @classmethod
    def from_env(
        cls,
        agent_id_var: str = "AGENTFENCE_AGENT_ID",
        api_key_var: str = "AGENTFENCE_API_KEY",
        gateway_url_var: str = "AGENTFENCE_GATEWAY_URL",
        timeout_seconds: float = 10.0,
    ) -> "AgentFence":
        """Securely initialize AgentFence SDK from environment variables."""
        agent_id = os.environ.get(agent_id_var, "").strip()
        api_key = os.environ.get(api_key_var, "").strip()
        gateway_url = os.environ.get(gateway_url_var, "http://localhost:3000").strip()
        return cls(
            agent_id=agent_id,
            api_key=api_key,
            gateway_url=gateway_url,
            timeout_seconds=timeout_seconds,
        )

    def __repr__(self) -> str:
        prefix = self._api_key[:10] + "..." if len(self._api_key) > 10 else "***"
        return f"AgentFence(agent_id={self.agent_id!r}, api_key_prefix={prefix!r}, gateway_url={self.gateway_url!r})"

    def health_check(self) -> Dict[str, Any]:
        """Verify gateway and database persistence health before initiating workflows."""
        req = urllib.request.Request(
            f"{self.gateway_url}/api/health/db",
            method="GET",
            headers={"Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise AgentFenceGatewayUnavailableError(
                f"Fail-closed: AgentFence health check failed ({exc}).",
                status_code=503,
            ) from exc

    def execute(
        self,
        tool: str,
        arguments: Dict[str, Any],
        resource_id: str = "default",
        classification: str = "INTERNAL",
        prompt_context: Optional[str] = None,
        source_trust: str = "TRUSTED_USER",
    ) -> Dict[str, Any]:
        """Submit a tool call through AgentFence. Fails closed if gateway or DB is unavailable."""
        endpoint = f"{self.gateway_url}/api/actions/intercept"
        payload = json.dumps(
            {
                "agentId": self.agent_id,
                "toolName": tool,
                "resourceId": resource_id,
                "resourceClassification": classification,
                "arguments": arguments,
                "promptContext": prompt_context,
                "sourceTrust": source_trust,
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            endpoint,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-AgentFence-Key": self._api_key,
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw_body = exc.read().decode("utf-8", errors="ignore")
            parsed: Dict[str, Any] = {}
            try:
                parsed = json.loads(raw_body)
            except Exception:
                parsed = {"raw": raw_body}
            err_msg = parsed.get("error", raw_body)

            if exc.code == 401:
                raise AgentFenceAuthError(
                    f"Agent authentication failed (HTTP 401): {err_msg}",
                    status_code=401,
                    details=parsed,
                ) from exc
            if exc.code == 503:
                raise AgentFenceGatewayUnavailableError(
                    f"Fail-closed gateway halt (HTTP 503): {err_msg}",
                    status_code=503,
                    details=parsed,
                ) from exc
            raise AgentFenceSecurityError(
                f"AgentFence gateway rejected request (HTTP {exc.code}): {err_msg}",
                status_code=exc.code,
                details=parsed,
            ) from exc
        except Exception as exc:
            # Fail-closed: never execute the underlying tool if gateway is unreachable
            raise AgentFenceGatewayUnavailableError(
                f"Fail-closed: AgentFence gateway unavailable ({exc}). Tool '{tool}' was NOT executed.",
                status_code=503,
            ) from exc

        action = data.get("actionRequest", {})
        approval = data.get("approvalRequest") or {}
        decision = action.get("decision", "BLOCK")

        if decision == "BLOCK":
            raise AgentFenceSecurityError(
                f"Operation BLOCKED by AgentFence (risk {action.get('risk', {}).get('totalScore', 100)}/100): "
                f"{action.get('decisionReason', 'Policy denied')}",
                status_code=403,
                details=action,
            )

        if decision == "REQUIRE_APPROVAL":
            raise AgentFenceApprovalRequired(
                f"Human approval required: {action.get('decisionReason', 'Pending review')}",
                approval_id=action.get("approvalId") or approval.get("id"),
                expires_at=approval.get("expiresAt"),
                action_request_id=action.get("id"),
            )

        if decision != "ALLOW" or not action.get("executed"):
            raise AgentFenceSecurityError(
                f"Fail-closed: Unexpected gateway decision '{decision}'.",
                status_code=403,
                details=action,
            )

        return action.get("executionResult", {})

    def wait_for_approval(
        self,
        approval_id: str,
        bearer_token: str,
        poll_interval_seconds: float = 2.0,
        max_wait_seconds: float = 120.0,
    ) -> Dict[str, Any]:
        """Poll a pending approval record until EXECUTED, REJECTED, CANCELLED, or EXPIRED."""
        deadline = time.monotonic() + max_wait_seconds
        url = f"{self.gateway_url}/api/approvals/{approval_id}"
        while time.monotonic() < deadline:
            req = urllib.request.Request(
                url,
                method="GET",
                headers={"Authorization": f"Bearer {bearer_token}"},
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                    approval = payload.get("approval", {})
                    status = approval.get("status")
                    if status == "EXECUTED":
                        return approval
                    if status in ("REJECTED", "EXPIRED", "CANCELLED"):
                        raise AgentFenceApprovalExpiredError(
                            f"Approval '{approval_id}' terminated with status '{status}'.",
                            status_code=410 if status == "EXPIRED" else 403,
                            details=approval,
                        )
            except AgentFenceSecurityError:
                raise
            except Exception as exc:
                raise AgentFenceGatewayUnavailableError(
                    f"Fail-closed: Unable to poll approval '{approval_id}' ({exc}).",
                    status_code=503,
                ) from exc
            time.sleep(poll_interval_seconds)

        raise AgentFenceApprovalExpiredError(
            f"Timed out waiting for approval '{approval_id}' after {max_wait_seconds}s.",
            status_code=408,
        )
