"""Organization unit and project budget threshold alerts (D4), as a maintenance task.

Budgets stay in the control plane (services/budgets.py). Their spend is measured on the Caps API chargeback ledger,
the same figures the budget status and the D4 suspend / review decisions use (governance._unit_budgets on the
chargeback report of the running month, services/caps_chargeback.py). Each threshold crossed in a month is announced
once to the governance webhook (governance.antigravity.webhook_url: Slack or Google Chat only, see
config.WEBHOOK_HOSTS); the aux document budget_alerts (budgets.ALERTS_DOC) records what was announced and starts over
every month. A threshold is recorded only after the webhook accepted the message, so a failed delivery is retried on
the next maintenance tick. Without the Caps API (no chargeback figures) the task is skipped with a status note.
"""

from __future__ import annotations

import logging

from .. import caps_client, config
from ..httpkit import ApiError

LOG = logging.getLogger("controlplane.budget_alerts")

MAX_LINES = 20
MAX_AUDIT_ALERTS = 50
PREFIX = "AI Control Plane budgets: "


def webhook_text(text):
    """The text with < and > replaced by the look-alikes ‹ and ›. Slack and Google Chat read <...> as mentions and
    links (<!channel>, <users/all>, <https://...|text>), and the texts carry names from the HR CSV (unit paths): those
    must stay plain text. Entities (&lt;) would be shown as written by Google Chat, so & and the rest stay as they are."""
    return str(text).replace("<", "\u2039").replace(">", "\u203a")


def webhook_url(ctx):
    """The configured webhook when it is an https URL of an allowed host (config.WEBHOOK_HOSTS), else ""."""
    url = ((ctx.settings.get("governance") or {}).get("antigravity") or {}).get("webhook_url") or ""
    return url if (url and config.valid_webhook(url)) else ""


def send_webhook(ctx, text):
    """Posts {"text": the sanitized text} to the webhook via DNS-pinned HTTPS (no redirects, 5 s).
    True when it answered 2xx."""
    url = webhook_url(ctx)
    if not url:
        return False
    try:
        import json
        from . import base as _base
        body = json.dumps({"text": webhook_text(text)}).encode("utf-8")
        with _base.open_pinned_https(url, method="POST", body=body,
                                     headers={"Content-Type": "application/json"},
                                     timeout=5, allowed_hosts=config.WEBHOOK_HOSTS,
                                     allow_redirects=False, check_status=False) as resp:
            resp.read(256)
            return 200 <= resp.status < 300
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("webhook delivery failed: %s", type(err).__name__)
        return False


def run(ctx):
    """One pass: announces the thresholds crossed this month and not announced yet. Returns a summary
    {"sent", "pending", "month"} or {"skipped": reason, "note"}; {"error": code, ...} when the delivery or the record
    failed (the maintenance tick then retries)."""
    from . import budgets, chargeback, governance, org_model
    if caps_client.client_for(ctx) is None:
        return {"skipped": "caps_api_not_configured",
                "note": "Budget alerts measure spend on the Caps API chargeback ledger, which is not configured."}
    if not webhook_url(ctx):
        return {"skipped": "no_webhook", "note": "No Slack or Google Chat webhook is set in the governance policy."}
    tree = budgets.load(ctx)
    if not tree.units and not tree.projects:
        return {"skipped": "no_budgets", "note": "No organization unit or project budget is set."}
    _flags, status = governance._unit_budgets(ctx, False, {}, None, None, [])   # pylint: disable=protected-access
    if status is None:
        codes = sorted({w["code"] for w in getattr(ctx, "warnings", []) or []})
        return {"error": "status_unavailable", "warnings": codes}
    month = chargeback.current_month(ctx)
    pending = budgets.new_alerts(status, month, budgets.load_alerts(ctx))
    if not pending:
        return {"sent": 0, "pending": 0, "month": month}
    org = org_model.load(ctx)
    lines = [budgets.alert_text(node, threshold, status, org) for node, threshold in pending[:MAX_LINES]]
    if len(pending) > MAX_LINES:
        lines.append("%d more budget alert(s)." % (len(pending) - MAX_LINES))
    if not send_webhook(ctx, PREFIX + " ".join(lines)):
        # Nothing is recorded: the same thresholds are announced on the next tick.
        return {"error": "webhook_failed", "sent": 0, "pending": len(pending), "month": month}
    try:
        recorded = budgets.record_alerts(ctx, month, pending)
    except (ApiError, ValueError) as err:
        LOG.warning("budget alerts sent but not recorded: %s", getattr(err, "code", type(err).__name__))
        return {"error": "record_failed", "sent": len(pending), "pending": len(pending), "month": month}
    governance.write_audit(ctx, "budget_alert", {
        "result": "success", "target": "%d thresholds" % len(pending), "month": month,
        "alerts": [{"budget": node["id"], "threshold": threshold} for node, threshold in pending[:MAX_AUDIT_ALERTS]]})
    return {"sent": len(pending), "recorded": len(recorded), "pending": 0, "month": month}
