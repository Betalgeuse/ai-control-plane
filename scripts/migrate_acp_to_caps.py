#!/usr/bin/env python3
"""Plans (and with --apply makes) the Caps API calls that move the AI Control Plane's caps state to the Caps API (S5).

Reads the control plane's settings document (settings.json) and budgets document (aux/budgets.json), from a local file
or gs://bucket/object (read with the control plane's own Google Cloud client and Application Default Credentials;
nothing is written to Cloud Storage), and the current Caps state (GET /v1/caps/policy, /v1/caps/users,
/v1/caps/projects). Then:

- exception rules -> Caps user rules: allow and limit -> PUT /v1/caps/users/{email} (until kept; a limit's cost cap in
  the Caps currency: as is when the currencies match, divided by --cost-fx when they differ, else left out with a
  warning); block -> PUT /v1/caps/users/{email} type=block + POST /v1/users/{email}/block. Credit terms (paidBudget,
  creditMonth) stay in the control plane (credit caps are computed there).
- running suspensions (also approved and held ones) -> POST /v1/users/{email}/block {until: the suspension end}. They
  must be blocks: the Caps API has no API for suspension records, and its first run would restore people it does not
  know as suspended.
- project budgets -> PUT /v1/caps/projects/{id} {monthly_usd, action, apply: false}; organization unit budgets stay
  in the control plane.
- the policy (caps, currency, period, reset time zone, enforcement mode, surfaces) -> PUT /v1/caps/policy, only with
  --apply-policy: an existing Caps policy is never overwritten otherwise.

Idempotent: a call whose result is already in place is skipped. The default is a dry run that prints the plan;
--apply sends it to CAPS_API_BASE_URL with the key in CAPS_API_KEY (environment only; it is never printed).

Usage:
  scripts/migrate_acp_to_caps.py --settings gs://BUCKET/control-plane/settings.json [--budgets PATH|gs://...]
                                 [--apply] [--apply-policy] [--confirm-service-account-impact]
                                 [--cost-fx RATE] [--json]
Exit codes: 0 = done (or planned), 1 = a Caps call failed, 2 = invalid input.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import math
import os
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(os.path.join(HERE, "..", "src"))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from controlplane import config  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.caps_client import CapsApiError, CapsClient  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.services import caps_governance  # noqa: E402  pylint: disable=wrong-import-position

POLICY_FIELDS = ("token_cap", "request_cap", "cost_cap", "currency", "period", "window", "reset_timezone",
                 "reset_time", "reset_weekday", "reset_day", "cycle_days", "cycle_start", "enforcement_mode",
                 "enforcement_backend", "default_block_services", "metered_surfaces")


class InputError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------------------
# Reading the control plane documents
# ---------------------------------------------------------------------------------------------------------------

def read_document(location, gcs_reader=None):
    """A JSON document from a local path or gs://bucket/object. None when the object or file does not exist."""
    if location.startswith("gs://"):
        bucket, _, obj = location[5:].partition("/")
        if not bucket or not obj:
            raise InputError("A gs:// location must look like gs://bucket/object.")
        raw = (gcs_reader or _gcs_read)(bucket, obj)
        if raw is None:
            return None
    else:
        if not os.path.isfile(location):
            return None
        with open(location, "rb") as fh:
            raw = fh.read()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InputError("%s is not a JSON document." % location)
    if not isinstance(doc, dict):
        raise InputError("%s is not a JSON object." % location)
    return doc


def _gcs_read(bucket, obj):
    """Reads one object with the control plane's Google Cloud client (Application Default Credentials)."""
    from controlplane.gcp import Gcp, GcpError
    url = "https://storage.googleapis.com/storage/v1/b/%s/o/%s" % (urllib.parse.quote(bucket, safe=""),
                                                                 urllib.parse.quote(obj, safe=""))
    try:
        content, _ = Gcp().request("GET", url, quota_project=None, params={"alt": "media"}, expect_json=False)
    except GcpError as err:
        if err.kind == "not_found":
            return None
        raise InputError("gs://%s/%s could not be read (%s)." % (bucket, obj, err.kind))
    return content


def default_budgets_location(settings_location):
    """<settings folder>/aux/budgets.json, the place the control plane keeps the budgets document."""
    if settings_location.startswith("gs://"):
        head, _, _ = settings_location.rpartition("/")
        return head + "/aux/budgets.json"
    return os.path.join(os.path.dirname(os.path.abspath(settings_location)), "aux", "budgets.json")


def effective_governance(doc):
    """(governance.antigravity effective settings, workspace time zone) of a settings document: built-in defaults
    plus the saved overrides."""
    merged = copy.deepcopy(config.DEFAULTS)
    overrides = doc.get("overrides") if isinstance(doc.get("overrides"), dict) else {}
    merged = config.deep_merge(merged, overrides)
    ag = (merged.get("governance") or {}).get("antigravity") or {}
    return ag, (merged.get("workspace") or {}).get("timezone") or "UTC"


def _parse(ts):
    if not ts:
        return None
    try:
        out = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return out if out.tzinfo else out.replace(tzinfo=dt.timezone.utc)


def _active(item, now):
    until = _parse(item.get("until"))
    return until is None or until > now


# ---------------------------------------------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------------------------------------------

def _step(method, path, body, reason, target=None, warning=None):
    out = {"method": method, "path": path, "body": body, "reason": reason, "target": target}
    if warning:
        out["warning"] = warning
    return out


def _quote(email):
    return CapsClient.quote(email)


def _same_rule(rule, body):
    if not isinstance(rule, dict) or rule.get("type") != body.get("type"):
        return False
    for key in ("until", "token_cap", "request_cap", "cost_cap"):
        a, b = rule.get(key), body.get(key)
        if key == "until":
            a, b = _parse(a), _parse(b)
        if a != b:
            return False
    return True


def build_plan(settings_doc, budgets_doc, caps_policy, caps_rows, caps_projects, *, apply_policy=False,
               cost_fx=None, confirm_service_account_impact=False, now=None):
    """The migration plan: {"steps": [...], "skipped": [...], "notes": [...], "policy": {...}}. caps_rows is
    {email: Caps UserCap row}; caps_projects {project: configured record}."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if cost_fx is not None:
        _fx = float(cost_fx)
        if not math.isfinite(_fx) or _fx <= 0:
            raise InputError("--cost-fx must be a finite positive number.")
    ag, tz = effective_governance(settings_doc)
    state = settings_doc.get("governance") if isinstance(settings_doc.get("governance"), dict) else {}
    steps, skipped, notes = [], [], []
    acp_currency = str(ag.get("currency") or "").upper()
    caps_currency = str((caps_policy or {}).get("currency") or "USD").upper()

    # Policy.
    # Fields newer than Caps API 1.9.0 stay out: an older one ignores them silently, and how several group caps are
    # combined can suspend people, which the dashboard shows first.
    wanted = {k: v for k, v in caps_governance.policy_body(ag, tz).items()
              if k not in caps_governance.NEWER_POLICY_FIELDS}
    diff = {k: wanted[k] for k in POLICY_FIELDS if k in wanted and (caps_policy or {}).get(k) != wanted[k]}
    if not diff:
        skipped.append({"what": "policy", "reason": "the Caps policy already matches"})
    elif apply_policy:
        added = sorted(set(wanted.get("default_block_services") or ()) -
                       set((caps_policy or {}).get("default_block_services") or ["antigravity"]))
        if added:
            # Turning a service on can suspend people and stop applications, and nobody sees whom in this script. The
            # dashboard shows it first (Settings > Governance > Enforcement), so the services of the Caps policy stay.
            wanted = {k: v for k, v in wanted.items() if k not in ("default_block_services", "metered_surfaces")}
            skipped.append({"what": "policy services", "reason": "%s would be newly blocked; turn it on in the "
                            "dashboard, which shows who is affected first" % ", ".join(added)})
        diff = {k: v for k, v in diff.items() if k in wanted}
    if diff and apply_policy:
        steps.append(_step("PUT", "/v1/caps/policy", wanted, "policy: %s" % ", ".join(sorted(diff)), "global"))
        if "currency" in wanted:
            caps_currency = wanted["currency"]
    elif diff and not apply_policy:
        skipped.append({"what": "policy", "reason": "differs in %s; pass --apply-policy to overwrite the Caps policy"
                        % ", ".join(sorted(diff))})

    # Exception rules.
    for item in state.get("exceptions") or []:
        if not isinstance(item, dict) or not item.get("email") or not _active(item, now):
            continue
        email = str(item["email"]).strip().lower()
        row = caps_rows.get(email) or {}
        kind = item.get("type")
        note = str(item.get("note") or "")[:200]
        if kind in ("allow", "limit"):
            body = {"type": kind, "note": note}
            if item.get("until"):
                body["until"] = item["until"]
            warning = None
            if kind == "limit":
                if item.get("tokenCap") is not None:
                    body["token_cap"] = int(item["tokenCap"])
                if item.get("requestCap") is not None:
                    body["request_cap"] = int(item["requestCap"])
                if item.get("costCap") is not None:
                    if isinstance(item["costCap"], bool):
                        raise InputError("costCap for %s must be a finite non-negative number." % email)
                    try:
                        raw_cost = float(item["costCap"])
                    except (TypeError, ValueError):
                        raise InputError("costCap for %s must be a finite non-negative number." % email)
                    if not math.isfinite(raw_cost) or raw_cost < 0:
                        raise InputError("costCap for %s must be a finite non-negative number." % email)
                    if not acp_currency or acp_currency == caps_currency:
                        body["cost_cap"] = raw_cost
                    elif cost_fx is not None:
                        fx = float(cost_fx)
                        if not math.isfinite(fx) or fx <= 0:
                            raise InputError("--cost-fx must be a finite positive number.")
                        converted = round(raw_cost / fx, 6)
                        if not math.isfinite(converted):
                            raise InputError("Converted costCap for %s must be finite." % email)
                        body["cost_cap"] = converted
                    else:
                        warning = ("cost cap %s %s left out: the Caps currency is %s; pass --cost-fx (%s per %s)"
                                   % (item["costCap"], acp_currency, caps_currency, acp_currency, caps_currency))
                if item.get("paidBudget") is not None or item.get("creditMonth") is not None:
                    notes.append("%s: credit terms (paid budget / monthly credit) stay in the control plane" % email)
                if not any(k in body for k in ("token_cap", "request_cap", "cost_cap")):
                    skipped.append({"what": "rule %s" % email, "reason": "no cap the Caps API can hold",
                                    "warning": warning})
                    continue
            if _same_rule(row.get("rule"), body):
                skipped.append({"what": "rule %s" % email, "reason": "already in the Caps API"})
                continue
            steps.append(_step("PUT", "/v1/caps/users/%s" % _quote(email), body, "%s rule" % kind, email, warning))
        elif kind == "block":
            body = {"type": "block", "note": note}
            if item.get("until"):
                body["until"] = item["until"]
            if not _same_rule(row.get("rule"), body):
                steps.append(_step("PUT", "/v1/caps/users/%s" % _quote(email), body, "block rule", email))
            want_until = _parse(item.get("until"))
            cur_restore = _parse(row.get("restore_at"))
            if row.get("status") == "blocked" and cur_restore == want_until:
                skipped.append({"what": "block %s" % email, "reason": "already blocked in the Caps API"})
            else:
                block_body = {"reason": note or "Migrated block rule of the AI Control Plane."}
                if item.get("until"):
                    block_body["until"] = item["until"]
                steps.append(_step("POST", "/v1/users/%s/block" % _quote(email), block_body, "block", email))

    # Running suspensions (approved and held ones too).
    rule_blocks = {str(e.get("email")).strip().lower() for e in state.get("exceptions") or []
                   if isinstance(e, dict) and e.get("email") and str(e.get("email")).strip()
                   and e.get("type") == "block" and _active(e, now)}
    for susp in state.get("suspensions") or []:
        if not isinstance(susp, dict) or not susp.get("email"):
            continue
        email = str(susp["email"]).strip().lower()
        until = _parse(susp.get("until"))
        if until is None or until <= now or email in rule_blocks:
            continue
        row = caps_rows.get(email) or {}
        if row.get("status") in ("blocked", "suspended"):
            skipped.append({"what": "suspension %s" % email, "reason": "already %s in the Caps API" % row["status"]})
            continue
        why = "approved suspension" if susp.get("approved") else ("held suspension" if susp.get("hold")
                                                                  else "suspension")
        steps.append(_step("POST", "/v1/users/%s/block" % _quote(email),
                           {"until": susp["until"], "reason": "Migrated %s of the AI Control Plane (%s)."
                            % (why, susp.get("trigger") or "auto")}, why, email))

    # Budgets.
    for node in (budgets_doc or {}).get("nodes") or []:
        if not isinstance(node, dict):
            continue
        if node.get("scope") == "unit":
            notes.append("unit budget %s stays in the control plane" % node.get("unitId"))
            continue
        project = str(node.get("project") or "").lower()
        if node.get("scope") != "project" or not project:
            continue
        try:
            raw_amount = float(node.get("monthlyPaidUsd"))
            if not math.isfinite(raw_amount):
                raise ValueError("non-finite")
            amount = round(raw_amount, 2)
        except (TypeError, ValueError):
            skipped.append({"what": "project budget %s" % project, "reason": "invalid amount"})
            continue
        action = node.get("action") if node.get("action") in ("hard_cap", "notify") else "notify"
        rec = caps_projects.get(project) or {}
        if rec.get("action") == action and rec.get("monthly_usd") is not None and \
                round(float(rec["monthly_usd"]), 2) == amount:
            skipped.append({"what": "project cap %s" % project, "reason": "already in the Caps API"})
            continue
        steps.append(_step("PUT", "/v1/caps/projects/%s" % urllib.parse.quote(project, safe=""),
                           {"monthly_usd": amount, "action": action, "apply": False, "dryRun": False},
                           "project budget (%s)" % action, project))

    deny = state.get("deny") if isinstance(state.get("deny"), dict) else {}
    attachments = [a for a in deny.get("attachments") or [] if isinstance(a, str)]
    if attachments:
        notes.append("the control plane's deny policy %s is recorded at %d attachment point(s): remove it with "
                     "scripts/acp_freeze_enforcement.sh --delete after the blocks above exist in the Caps API"
                     % (deny.get("policyId") or "ai-control-plane-caps", len(attachments)))
    if confirm_service_account_impact:
        for step in steps:
            if isinstance(step.get("body"), dict):
                step["body"] = dict(step["body"], confirm_service_account_impact=True)
    return {"steps": steps, "skipped": skipped, "notes": notes,
            "policy": {"acpCurrency": acp_currency or None, "capsCurrency": caps_currency, "differs": sorted(diff)}}


# ---------------------------------------------------------------------------------------------------------------
# Caps API
# ---------------------------------------------------------------------------------------------------------------

def caps_state(client):
    policy = client.get("/v1/caps/policy", fresh=True).data or {}
    rows = {}
    reply = client.get_all("/v1/caps/users", {"limit": 500, "fresh": True}, max_pages=40, fresh=True)
    if (reply.data or {}).get("truncated"):
        raise CapsApiError(500, "pagination_truncated",
                           "Caps API /v1/caps/users response was truncated at 40 pages.")
    for row in (reply.data or {}).get("data") or []:
        if isinstance(row, dict) and row.get("email"):
            rows[str(row["email"]).strip().lower()] = row
    projects = {}
    proj_reply = client.get_all("/v1/caps/projects", {"fresh": True}, max_pages=40, fresh=True)
    if (proj_reply.data or {}).get("truncated"):
        raise CapsApiError(500, "pagination_truncated",
                           "Caps API /v1/caps/projects response was truncated at 40 pages.")
    for row in (proj_reply.data or {}).get("data") or []:
        if isinstance(row, dict) and isinstance(row.get("configured"), dict) and row.get("project_id"):
            projects[str(row["project_id"]).strip().lower()] = row["configured"]
    return policy, rows, projects


def apply_plan(client, plan, out=sys.stdout, *, confirm_service_account_impact=False):
    """Sends every step (in order; stops at the first failure). Returns the number of failed steps (0 or 1)."""
    for i, step in enumerate(plan["steps"], 1):
        body = step.get("body")
        if confirm_service_account_impact and isinstance(body, dict) and not body.get("confirm_service_account_impact"):
            body = dict(body, confirm_service_account_impact=True)
        try:
            _, request_id = client.write_ex(step["method"], step["path"], body)
        except CapsApiError as err:
            if (err.status == 409 and err.code == "service_account_confirmation_required"
                    and confirm_service_account_impact
                    and not (isinstance(body, dict) and body.get("confirm_service_account_impact") is True)):
                retry_body = dict(body, confirm_service_account_impact=True) if isinstance(body, dict) else {
                    "confirm_service_account_impact": True
                }
                try:
                    _, request_id = client.write_ex(step["method"], step["path"], retry_body)
                except CapsApiError as retry_err:
                    err = retry_err
                else:
                    print("applied %d/%d %s %s (request %s)" % (i, len(plan["steps"]), step["method"], step["path"],
                                                               request_id or "-"), file=out)
                    continue
            hint = ""
            if err.status == 409 and err.code == "service_account_confirmation_required" and not confirm_service_account_impact:
                hint = " (re-run with --confirm-service-account-impact after verifying affected service accounts)"
            print("FAILED %d/%d %s %s: HTTP %s %s (request %s)%s" % (i, len(plan["steps"]), step["method"],
                                                                      step["path"], err.status, err.message,
                                                                      err.request_id or "-", hint), file=out)
            return 1
        print("applied %d/%d %s %s (request %s)" % (i, len(plan["steps"]), step["method"], step["path"],
                                                   request_id or "-"), file=out)
    return 0


def print_plan(plan, out=sys.stdout):
    print("Caps API migration plan: %d call(s), %d skipped" % (len(plan["steps"]), len(plan["skipped"])), file=out)
    for step in plan["steps"]:
        print("  %-6s %s  %s  # %s%s" % (step["method"], step["path"], json.dumps(step["body"], sort_keys=True),
                                       step["reason"], ("  WARNING: " + step["warning"]) if step.get("warning")
                                       else ""), file=out)
    for item in plan["skipped"]:
        print("  skip   %s: %s%s" % (item["what"], item["reason"], ("  WARNING: " + item["warning"])
                                     if item.get("warning") else ""), file=out)
    for note in plan["notes"]:
        print("  note   %s" % note, file=out)


def main(argv=None, environ=None, gcs_reader=None, client_factory=None, out=sys.stdout):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--settings", required=True, help="settings.json: a local path or gs://bucket/object")
    parser.add_argument("--budgets", help="aux/budgets.json (default: next to the settings document)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print the plan only (the default)")
    mode.add_argument("--apply", action="store_true", help="send the plan to the Caps API")
    parser.add_argument("--apply-policy", action="store_true", help="also overwrite the Caps policy")
    parser.add_argument("--confirm-service-account-impact", action="store_true",
                        help="send confirm_service_account_impact=true for rules/blocks that can affect service "
                             "accounts (resolves HTTP 409 service_account_confirmation_required)")
    parser.add_argument("--cost-fx", type=float, help="control plane currency units per Caps currency unit")
    parser.add_argument("--json", action="store_true", help="print the plan as JSON")
    args = parser.parse_args(argv)
    try:
        settings_doc = read_document(args.settings, gcs_reader)
        if settings_doc is None:
            raise InputError("%s does not exist." % args.settings)
        budgets_location = args.budgets or default_budgets_location(args.settings)
        budgets_doc = read_document(budgets_location, gcs_reader) or {}
        if args.cost_fx is not None and (not math.isfinite(args.cost_fx) or args.cost_fx <= 0):
            raise InputError("--cost-fx must be a finite positive number.")
    except InputError as err:
        print("error: %s" % err, file=sys.stderr)
        return 2
    base, key = environ.get("CAPS_API_BASE_URL") or "", environ.get("CAPS_API_KEY") or ""
    if not base or not key:
        print("error: set CAPS_API_BASE_URL and CAPS_API_KEY (the key is read from the environment only)",
              file=sys.stderr)
        return 2
    try:
        client = (client_factory or (lambda b, k: CapsClient(b, k, environ=environ)))(base, key)
    except ValueError as err:
        print("error: %s" % err, file=sys.stderr)
        return 2
    try:
        policy, rows, projects = caps_state(client)
    except CapsApiError as err:
        print("error: the Caps API could not be read: HTTP %s %s" % (err.status, err.message), file=sys.stderr)
        return 1
    try:
        plan = build_plan(settings_doc, budgets_doc, policy, rows, projects, apply_policy=args.apply_policy,
                          cost_fx=args.cost_fx,
                          confirm_service_account_impact=args.confirm_service_account_impact)
    except InputError as err:
        print("error: %s" % err, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(plan, indent=2, sort_keys=True), file=out)
    else:
        print_plan(plan, out)
    if not args.apply:
        print("dry run: nothing was sent (pass --apply to send the plan)", file=out)
        return 0
    return apply_plan(client, plan, out, confirm_service_account_impact=args.confirm_service_account_impact)


if __name__ == "__main__":
    sys.exit(main())
