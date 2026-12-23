"""Budgets and project spend caps through the Caps API.

The Caps API is required (the routes answer 503 caps_api_not_configured without it); budgets.py keeps the budget
document storage and validation that these handlers build on.

- Organization unit budgets (D4) stay in the control plane (HR tree rollup, thresholds, suspend / review / notify):
  they are stored in the aux document as before and measured on the Caps chargeback figures (chargeback.py in Caps
  mode); their suspend and review actions act through the Caps status adapter (caps_governance).
- Project budgets: POST /api/v1/budgets stores every node in the aux document (thresholds and the rollback copy) and,
  before that, syncs only the project nodes that map to a Caps project cap (caps_action): a notify budget becomes a
  Caps cap with action "notify" (alerts, never an IAM deny), and a hard_cap budget becomes a Caps cap with action
  "hard_cap" only when the administrator turned spend caps on (governance.antigravity.spend_caps). A Caps hard cap
  denies every identity in the project (also service accounts), so a budget save never creates one otherwise; such a
  node stays in the control plane (alerts only). The action is always sent explicitly (the Caps API defaults to
  hard_cap). Caps project caps of earlier project nodes that no longer map are deleted. Nothing is saved when a Caps
  call fails (HTTP 503, fail closed).
- Spend caps: GET reads GET /v1/caps/projects, apply sends PUT /v1/caps/projects/{id} {apply: true, dryRun} for every
  hard-capped project, lift sends POST /v1/caps/projects/{id}/lift.
Every forwarded write is audited by the control plane with the administrator as the actor and the Caps request ids.
"""

from __future__ import annotations

# Reuses private helpers of budgets.py and caps_governance.py (admin check, spend caps flag, Caps reads).
# pylint: disable=protected-access

import logging
import math

from .. import caps_client
from ..caps_client import CapsApiError, CapsClient
from ..httpkit import ApiError
from ..settings_store import aux_docs
from . import budgets, caps_governance, caps_identity, caps_policy, pricing_sync

LOG = logging.getLogger("controlplane.caps_budgets")

PROJECTS_PATH = "/v1/caps/projects"
PROJECT_PATH = "/v1/caps/projects/{project_id}"
LIFT_PATH = "/v1/caps/projects/{project_id}/lift"
ENDPOINTS = (("GET", PROJECTS_PATH), ("PUT", PROJECT_PATH), ("DELETE", PROJECT_PATH), ("POST", LIFT_PATH))


def _path(template, project):
    return template.replace("{project_id}", CapsClient.quote(project))


def caps_projects(ctx, fresh=None):
    """The GET /v1/caps/projects answer (dict)."""
    client = caps_governance._require_client(ctx)
    use_fresh = caps_governance._fresh(client) if fresh is None else bool(fresh)
    reply = client.get(PROJECTS_PATH, {"fresh": True if use_fresh else None}, fresh=use_fresh)
    caps_governance._note(ctx, PROJECTS_PATH, reply)
    return reply.data if isinstance(reply.data, dict) else {}


def _configured(data):
    """{project: configured record} of the Caps project caps."""
    out = {}
    for row in (data or {}).get("data") or []:
        if isinstance(row, dict) and isinstance(row.get("configured"), dict) and row.get("project_id"):
            out[str(row["project_id"]).lower()] = row["configured"]
    return out


def _clean_str_list(value):
    if not isinstance(value, list):
        return None
    out = []
    for item in value:
        if isinstance(item, str) and item.strip():
            s = item.strip()
            if s not in out:
                out.append(s)
    return out


def _explicit_project_extras(raw_nodes):
    """Extracts optional explicit `services` / `exceptions` overrides passed on raw project budget nodes."""
    extras = {}
    if not isinstance(raw_nodes, list):
        return extras
    for entry in raw_nodes:
        if not isinstance(entry, dict) or entry.get("scope") != "project":
            continue
        proj = str(entry.get("project") or "").strip().lower()
        if not proj:
            continue
        rec = {}
        if "services" in entry and isinstance(entry["services"], list):
            svcs = _clean_str_list(entry["services"])
            if svcs:
                rec["services"] = svcs
        if "exceptions" in entry and isinstance(entry["exceptions"], list):
            rec["exceptions"] = _clean_str_list(entry["exceptions"]) or []
        if rec:
            extras[proj] = rec
    return extras


def _rec_currency(rec):
    raw = str((rec or {}).get("currency") or "").strip().upper() if isinstance(rec, dict) else ""
    return raw if (len(raw) == 3 and raw.isalpha()) else "USD"


def _rec_amount(rec):
    if not isinstance(rec, dict):
        return None
    ccy = _rec_currency(rec)
    if ccy == "USD" and rec.get("monthly_usd") is not None:
        raw = rec.get("monthly_usd")
    else:
        raw = rec.get("amount") if rec.get("amount") is not None else rec.get("monthly_usd")
    if isinstance(raw, bool) or raw is None:
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _convert_usd_to_ccy(ctx, amount_usd, currency):
    """Converts a USD budget amount to `currency` via pricing_sync.fx_rate, or returns None when FX is unavailable."""
    ccy = str(currency or "USD").strip().upper()
    if ccy == "USD":
        return round(float(amount_usd), 2)
    if ctx is None:
        return None
    try:
        info = pricing_sync.fx_rate(ctx, ccy)
    except Exception:  # pylint: disable=broad-except
        return None
    if not isinstance(info, dict):
        return None
    raw_rate = info.get("rate")
    if isinstance(raw_rate, bool) or raw_rate is None:
        return None
    try:
        rate = float(raw_rate)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(rate) or rate <= 0:
        return None
    return round(float(amount_usd) * rate, 2)


def _project_cap_body(amount, action, existing=None, explicit=None, apply=False, dry_run=False, ctx=None, project=None):
    """Builds a PUT /v1/caps/projects/{project_id} body while preserving existing `services`, `exceptions`, and
    `currency` so budget saves / spend-cap applies never wipe custom project cap rules on legacy or current Caps API.
    For non-USD currencies, converts the USD budget `amount` via FX and sends `amount` + `currency` (Caps API rejects
    `monthly_usd`-only when currency != USD), refusing with 409 when no exchange rate is available."""
    existing = existing if isinstance(existing, dict) else {}
    explicit = explicit if isinstance(explicit, dict) else {}
    ccy = str(existing.get("currency") or "").strip().upper()
    valid_ccy = len(ccy) == 3 and ccy.isalpha()
    if valid_ccy and ccy != "USD":
        converted = _convert_usd_to_ccy(ctx, amount, ccy)
        if converted is None:
            raise ApiError(
                "conflict",
                "No exchange rate for USD/%s is available, so the USD budget for %s cannot be synced to its "
                "existing %s project cap." % (ccy, project or "this project", ccy),
                details={"reason": "fx_unavailable", "currency": ccy, "project": project},
            )
        body = {"amount": converted, "currency": ccy, "action": action, "apply": bool(apply), "dryRun": bool(dry_run)}
    else:
        body = {"monthly_usd": amount, "action": action, "apply": bool(apply), "dryRun": bool(dry_run)}
        if valid_ccy:
            body["currency"] = ccy
    if "services" in explicit:
        body["services"] = list(explicit["services"])
    else:
        prev_svcs = _clean_str_list(existing.get("services"))
        if prev_svcs:
            body["services"] = prev_svcs
    if "exceptions" in explicit:
        body["exceptions"] = list(explicit["exceptions"])
    elif isinstance(existing.get("exceptions"), list):
        body["exceptions"] = _clean_str_list(existing.get("exceptions")) or []
    if existing.get("service_accounts") in ("block", "exempt"):
        body["service_accounts"] = existing["service_accounts"]   # a budget save never changes who the cap stops
    return body


HARD_CAP_CHOICE = ("Set the hard cap of %s under Antigravity Controls > Project caps first. That page asks whether the cap "
                   "also stops service accounts.")
HARD_CAP_IMPACT = ("The hard cap of %s would stop the project now, or its impact cannot be determined. Change it under "
                   "Antigravity Controls > Project caps, where the impact is shown first.")


def _guard_hard_cap(ctx, project, record, body):
    """With a Caps API 1.9.0 a budget never creates a hard cap that stops service accounts unasked, and never one that
    stops the project at once: both are decided on the project caps page. Raises ApiError; an older API is unchanged."""
    feats = caps_identity.features(ctx)["capabilities"]
    if body.get("action") != "hard_cap":
        return
    if caps_identity.PROJECT_ACCOUNTS in feats and record.get("action") != "hard_cap" and \
            record.get("service_accounts") != "exempt":
        raise ApiError("conflict", HARD_CAP_CHOICE % project)
    amount = body.get("amount", body.get("monthly_usd"))
    try:
        caps_policy.confirm_change(ctx, "project", project, "PUT",
                                   dict(body, amount=amount, currency=body.get("currency") or "USD"), record)
    except ApiError as err:
        if (err.details or {}).get("preview"):
            raise ApiError("conflict", HARD_CAP_IMPACT % project)
        raise


def _call(fw, method, template, project, body=None, ok_statuses=(), *, invalidate=True):
    """A project-cap write through the Forwarder (path template recorded for the audit entry)."""
    path = _path(template, project)
    rec = {"method": method, "path": template, "target": project}
    body = fw.confirmed(body)
    params = fw.write_params(method)
    try:
        kwargs = {}
        if params:
            kwargs["params"] = params
        if not invalidate:
            kwargs["invalidate"] = False
        data, request_id = fw.client.write_ex(method, path, body, **kwargs)
    except CapsApiError as err:
        rec.update(status=err.status, code=err.code, requestId=err.request_id)
        fw.calls.append(rec)
        if err.status in ok_statuses:
            return None
        raise
    rec.update(status=200, requestId=request_id)
    fw.calls.append(rec)
    return data if isinstance(data, dict) else {}


def caps_action(ctx, node):
    """The Caps project cap action of a budget node, or None when the node stays in the control plane: notify ->
    "notify"; hard_cap -> "hard_cap" only with spend caps on; unit budgets and anything else -> None."""
    if node.get("scope") != "project":
        return None
    if node.get("action") == "notify":
        return "notify"
    if node.get("action") == "hard_cap" and budgets._spend_caps_on(ctx):
        return "hard_cap"
    return None


# ---------------------------------------------------------------------------------------------------------------
# GET / POST /api/v1/budgets
# ---------------------------------------------------------------------------------------------------------------

def get_budgets(ctx):
    """The local budgets answer; project nodes are compared with the Caps project caps (warnings when they differ).
    The local answer (chargeback figures of the budget status) and the Caps project caps are read in parallel."""
    client = caps_governance._require_client(ctx)
    res = client.run_parallel({"local": lambda: budgets.get_budgets(ctx), "projects": lambda: caps_projects(ctx)})
    ok_l, out = res["local"]
    if not ok_l:
        raise out
    ok_p, projects = res["projects"]
    if not ok_p:
        if not isinstance(projects, CapsApiError):
            raise projects
        caps_governance._warn(ctx, PROJECTS_PATH, projects)
        return out
    configured = _configured(projects)
    nodes = {n["project"]: n for n in out.get("nodes") or [] if caps_action(ctx, n)}
    differ = []
    missing_fx = set()
    for project, node in nodes.items():
        rec = configured.get(project)
        if rec is None or rec.get("action") != caps_action(ctx, node):
            differ.append(project)
            continue
        rec_ccy = _rec_currency(rec)
        expected = _convert_usd_to_ccy(ctx, node.get("monthlyPaidUsd") or 0, rec_ccy)
        actual = _rec_amount(rec)
        if expected is None:
            missing_fx.add(rec_ccy)
            differ.append(project)
        elif actual is None or round(actual, 2) != round(expected, 2):
            differ.append(project)
    if missing_fx:
        ctx.warn("pricing:fx", "fx_unavailable",
                 "No exchange rate for %s is available to compare non-USD project caps against USD budgets."
                 % ", ".join("USD/%s" % c for c in sorted(missing_fx)))
    extra = sorted(set(configured) - set(nodes))
    if differ or extra:
        ctx.warn(caps_governance.caps_usage.source_label(PROJECTS_PATH), "partial_data",
                 "%d project budget(s) differ from the Caps API project caps and %d project cap(s) exist only in the "
                 "Caps API. Saving the budgets syncs the differing ones; manage the caps that exist only in the Caps "
                 "API there, or add a matching project budget here." % (len(differ), len(extra)))
    out["capsProjects"] = {"configured": len(configured), "differ": differ[:50], "onlyInCaps": extra[:50]}
    return out


def budgets_viewer_view(data):
    """GET /api/v1/budgets for viewers and guests: redacts project-ID lists in capsProjects."""
    if not isinstance(data, dict):
        return data
    cp = data.get("capsProjects")
    if not isinstance(cp, dict):
        return data
    out = dict(data)
    out["capsProjects"] = {
        "configured": cp.get("configured"),
        "differ": [],
        "onlyInCaps": [],
        "differCount": len(cp.get("differ") or ()),
        "onlyInCapsCount": len(cp.get("onlyInCaps") or ()),
        "adminOnly": True,
    }
    return out


def save_budgets(ctx):
    """POST /api/v1/budgets in Caps mode: validated like the local path; project nodes are synced to the Caps API
    first, then every node is saved in the aux document."""
    budgets._require_admin(ctx)
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    if "nodes" not in body:
        raise ApiError("bad_request", "Field 'nodes' is required.")
    from . import org_model
    raw = body.get("nodes")
    hard = isinstance(raw, list) and any(isinstance(n, dict) and n.get("action") == "hard_cap" for n in raw)
    nodes = budgets.validate_nodes(raw, org_model.load(ctx),
                                   workspace=budgets.workspace_projects(ctx) if hard else None)
    raw_extras = _explicit_project_extras(raw)
    prev_tree = budgets.load(ctx)
    previous = {n["project"]: n for n in prev_tree.nodes if n.get("scope") == "project"}
    wanted = {n["project"]: n for n in nodes if caps_action(ctx, n)}
    local_only = sorted(n["project"] for n in nodes if n["scope"] == "project" and not caps_action(ctx, n))
    try:
        configured = _configured(caps_projects(ctx, fresh=True))
    except CapsApiError as err:
        raise caps_governance.Forwarder(ctx).fail("budgets_save", "budgets", err)
    # What earlier budget saves wrote to the Caps API. Documents saved before this record existed fall back to the
    # previous budget nodes (the value such a save would have written).
    if prev_tree.caps_written is not None:
        written_before = dict(prev_tree.caps_written)
    else:
        written_before = {p: {"amount": round(float(n["monthlyPaidUsd"]), 2), "action": caps_action(ctx, n)}
                          for p, n in previous.items() if caps_action(ctx, n)}
    written = {}
    deleted_projects = set()
    fw = caps_governance.Forwarder(ctx)
    synced = {"put": 0, "deleted": 0, "unchanged": 0, "kept": []}
    planned_bodies = {}
    for project, node in sorted(wanted.items()):   # every hard cap and FX conversion is checked before anything is written
        rec, amount = configured.get(project) or {}, round(float(node["monthlyPaidUsd"]), 2)
        put_body = _project_cap_body(amount, caps_action(ctx, node), existing=rec,
                                     explicit=raw_extras.get(project) or {}, ctx=ctx, project=project)
        planned_bodies[project] = put_body
        target_ccy = put_body.get("currency") or "USD"
        target_amt = put_body["amount"] if target_ccy != "USD" else amount
        if not _cap_equals(rec, {"amount": target_amt, "action": put_body["action"], "currency": target_ccy}) or \
                put_body.get("services") != _clean_str_list(rec.get("services")):
            _guard_hard_cap(ctx, project, rec, put_body)
    try:
        for project, node in sorted(wanted.items()):
            rec = configured.get(project) or {}
            extra = raw_extras.get(project) or {}
            amount = round(float(node["monthlyPaidUsd"]), 2)
            action = caps_action(ctx, node)
            put_body = planned_bodies[project]
            target_ccy = put_body.get("currency") or "USD"
            target_amt = put_body["amount"] if target_ccy != "USD" else amount
            written_entry = {"amount": target_amt, "action": action, "currency": target_ccy}
            same_svcs = ("services" not in extra) or (_clean_str_list(rec.get("services")) == extra["services"])
            same_excs = ("exceptions" not in extra) or ((_clean_str_list(rec.get("exceptions")) or []) == extra["exceptions"])
            if rec and _cap_equals(rec, written_entry) and same_svcs and same_excs:
                synced["unchanged"] += 1
                # A matching cap that budgets did not write (created in the Caps API) stays foreign: removing the
                # budget later never deletes it.
                if _cap_equals(rec, written_before.get(project)):
                    written[project] = written_entry
                continue
            _call(fw, "PUT", PROJECT_PATH, project, put_body)
            written[project] = written_entry
            synced["put"] += 1
        for project in sorted((set(previous) - set(wanted)) & set(configured)):
            # Money-critical: delete only a cap that this control plane wrote and that still has the written value.
            # A cap created or changed in the Caps API (or by another tool) is left in place and reported.
            if not _cap_equals(configured[project], written_before.get(project)):
                synced["kept"].append(project)
                continue
            _call(fw, "DELETE", PROJECT_PATH, project, ok_statuses=(404,))
            deleted_projects.add(project)
            synced["deleted"] += 1
    except CapsApiError as err:
        if synced["put"] or synced["deleted"]:
            partial_written = {p: dict(v) for p, v in written_before.items()
                               if p not in deleted_projects and isinstance(v, dict)}
            partial_written.update({p: dict(v) for p, v in written.items()})
            try:
                def _persist_partial(doc):
                    if isinstance(doc, dict):
                        doc["capsWritten"] = partial_written
                aux_docs(getattr(ctx, "app", None)).mutate(budgets.DOC, _persist_partial)
            except Exception:  # pylint: disable=broad-except
                LOG.warning("failed to persist partial capsWritten after budget sync error")
            caps_governance.after_write(ctx)
        raise fw.fail("budgets_save", "budgets", err, {"synced": synced})
    out = budgets.save_budgets(ctx, caps_written=written)
    if fw.calls:
        fw.audit("caps_project_caps_sync", {"result": "success", "target": "%d projects" % len(wanted),
                                           **{k: (len(v) if isinstance(v, list) else v) for k, v in synced.items()}})
    if synced["kept"]:
        ctx.warn(caps_governance.caps_usage.source_label(PROJECTS_PATH), "caps_kept",
                 "%d project cap(s) were not deleted because the Caps API value was not written by these budgets "
                 "(created or changed there): %s. Remove them in the Caps API if they are no longer wanted."
                 % (len(synced["kept"]), ", ".join(synced["kept"][:10])))
    caps_governance.after_write(ctx)
    out["capsSync"] = dict(synced, localOnly=local_only)
    return out


def _cap_equals(configured, written):
    """True when a Caps project cap record ({monthly_usd | amount, action, currency?}) has the amount, currency and
    action of `written` ({"amount", "action", "currency?"}); False when `written` is missing."""
    if not isinstance(configured, dict) or not isinstance(written, dict):
        return False
    amt = _rec_amount(configured)
    if amt is None:
        return False
    try:
        same_amount = round(float(amt), 2) == round(float(written.get("amount")), 2)
    except (TypeError, ValueError):
        return False
    same_ccy = _rec_currency(configured) == _rec_currency(written)
    return same_amount and same_ccy and configured.get("action") == written.get("action")


# ---------------------------------------------------------------------------------------------------------------
# Spend caps
# ---------------------------------------------------------------------------------------------------------------

def spend_caps_status(ctx):
    """The spend-caps answer shape ({enabled, accountConfigured, desired, caps, currency, plan, error}) from
    GET /v1/caps/projects."""
    data = caps_projects(ctx)
    desired = {}
    for node in budgets.load(ctx).nodes:
        if node.get("scope") == "project" and node.get("action") == "hard_cap":
            desired[node["project"]] = node["monthlyPaidUsd"]
    caps, plan = {}, []
    currency = data.get("billing_currency") or "USD"
    for row in data.get("data") or []:
        if not isinstance(row, dict) or not row.get("project_id"):
            continue
        project = str(row["project_id"]).lower()
        billing = row.get("cloud_billing_spend_cap") if isinstance(row.get("cloud_billing_spend_cap"), dict) else None
        deny = row.get("iam_deny_cap") if isinstance(row.get("iam_deny_cap"), dict) else None
        live = billing or deny or {}
        if live:
            caps[project] = {"amount": live.get("amount"), "currency": live.get("currency") or currency,
                             "outputState": live.get("state"),
                             "reconciling": (deny or {}).get("enforcement_status") == "propagating"}
    for project, amount in sorted(desired.items()):
        cur = caps.get(project) or {}
        plan_ccy = (cur.get("currency") or currency) if cur else currency
        cur_ccy = _rec_currency({"currency": plan_ccy})
        expected = _convert_usd_to_ccy(ctx, amount, cur_ccy)
        op = "none" if (cur.get("amount") is not None and expected is not None and
                        round(float(cur["amount"]), 2) == round(expected, 2)) else ("update" if cur else "create")
        blocked = "fx_unavailable" if (cur_ccy != "USD" and expected is None) else None
        plan.append({"project": project, "amount": amount, "amountCurrency": "USD",
                     "amountInCurrency": expected, "current": cur.get("amount"),
                     "currency": plan_ccy,
                     "state": cur.get("outputState"), "op": op, "blocked": blocked})
    sync = data.get("billing_sync") if isinstance(data.get("billing_sync"), dict) else {}
    return {"enabled": budgets._spend_caps_on(ctx),
            "accountConfigured": bool(data.get("billing_account_configured")),
            "desired": desired, "caps": caps, "currency": currency, "plan": plan,
            "error": data.get("sync_error") or None, "mode": data.get("enforcement_mode"),
            "billingSync": sync.get("status"), "source": caps_governance.SOURCE}


def get_spend_caps(ctx):
    try:
        return spend_caps_status(ctx)
    except CapsApiError as err:
        caps_governance._warn(ctx, PROJECTS_PATH, err)
        return {"enabled": budgets._spend_caps_on(ctx), "accountConfigured": False, "desired": {}, "caps": {},
                "currency": None,
                "plan": [], "error": "The Caps API could not be read: %s" % err.message}


def apply_spend_caps(ctx):
    """POST .../spend-caps/apply {dryRun (default true)} in Caps mode: PUT /v1/caps/projects/{id} with apply=true for
    every hard-capped project budget."""
    budgets._require_admin(ctx)
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    dry_run = body.get("dryRun")
    if dry_run is None:
        dry_run = True
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be true or false.")
    if not budgets._spend_caps_on(ctx):
        raise ApiError("not_configured", "Spend caps are off. A Caps API hard cap denies every identity in the "
                                         "project, so turn spend caps on in Settings first.")
    desired = [(n["project"], n["monthlyPaidUsd"]) for n in budgets.load(ctx).nodes
               if n.get("scope") == "project" and n.get("action") == "hard_cap"]
    fw = caps_governance.Forwarder(ctx)
    try:
        configured = _configured(caps_projects(ctx, fresh=True)) if desired else {}
    except CapsApiError as err:
        raise fw.fail("spend_caps_apply", "%d projects" % len(desired), err)
    results = []
    for project, amount in desired:
        try:
            put_body = _project_cap_body(round(float(amount), 2), "hard_cap",
                                         existing=configured.get(project), apply=True, dry_run=bool(dry_run),
                                         ctx=ctx, project=project)
            if not dry_run:
                _guard_hard_cap(ctx, project, configured.get(project) or {}, put_body)
            data = _call(fw, "PUT", PROJECT_PATH, project, put_body, invalidate=not dry_run)
        except ApiError as err:
            results.append({"project": project, "amount": amount, "status": "failed", "message": err.message})
            continue
        except CapsApiError as err:
            if err.unavailable and not results:
                raise fw.fail("spend_caps_apply", "%d projects" % len(desired), err)
            unknown = err.code == "caps_api_timeout" or err.status == 504
            entry = {"project": project, "amount": amount, "status": "failed",
                     "message": caps_client.UNKNOWN_RESULT if unknown else err.message}
            if unknown:
                entry["resultUnknown"] = True
            results.append(entry)
            continue
        res = (data or {}).get("apply_result") if isinstance((data or {}).get("apply_result"), dict) else {}
        results.append({"project": project, "amount": amount, "status": res.get("status") or
                        ("dry_run" if dry_run else "configured"), "message": res.get("error") or ""})
    audit_logged = None
    if not dry_run:
        counts = {}
        for item in results:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        audit_logged = fw.audit("spend_caps_apply", {"results": counts, "planned": len(desired)})
        caps_governance.after_write(ctx)
    return {"dryRun": dry_run, "plan": [{"project": p, "amount": a} for p, a in desired], "results": results,
            "auditLogged": audit_logged}


def lift_spend_cap(ctx):
    """POST .../spend-caps/lift {project} in Caps mode: POST /v1/caps/projects/{id}/lift."""
    budgets._require_admin(ctx)
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    project = str(body.get("project") or "").strip().lower()
    from .. import config
    if not config.valid_project(project):
        raise ApiError("bad_request", "Field 'project' must be a project id.")
    fw = caps_governance.Forwarder(ctx)
    try:
        data = _call(fw, "POST", LIFT_PATH, project, {}, ok_statuses=(404,))
    except CapsApiError as err:
        raise fw.fail("spend_cap_lift", project, err)
    if data is None:
        result = {"project": project, "status": "not_found", "message": "No project cap is configured in the Caps "
                                                                        "API for this project."}
    else:
        result = {"project": project, "status": data.get("status") or "lifted", "message": data.get("message") or ""}
    result["auditLogged"] = fw.audit("spend_cap_lift", {"project": project, "status": result["status"]})
    caps_governance.after_write(ctx)
    return result
