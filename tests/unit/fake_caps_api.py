"""Fake Caps API (gcp-ai-usage-caps-api v1.4.9) for offline tests, standard library only.

A ThreadingHTTPServer on 127.0.0.1 that serves the endpoints the control plane reads, from in-memory data:

- GET /v1/health, /v1/usage/users (filters email / surface, cursor pages), /v1/usage/facts (hour / day buckets in
  UTC, start_time / end_time window, filters email / surface / model, any group_by, cursor pages), /v1/usage/models,
  /v1/pricing;
- caps state (S4): GET/PUT /v1/caps/policy, GET /v1/caps/users (cursor pages of the cap status computed from the
  atoms of the current window, rules, blocks and suspensions), PUT/DELETE /v1/caps/users/{email}, POST
  /v1/users/{email}/block|unblock, POST /v1/caps/enforce (dryRun defaults to true, like the real API), GET
  /v1/audit-logs, GET /v1/caps/projects, PUT/DELETE /v1/caps/projects/{id}, POST /v1/caps/projects/{id}/lift;
- GET /v1/billing/users (S7): per user and project chargeback of a month, credit on Antigravity Gemini models only
  (v1.4.9), cursor pages of at most 500.

FakeCapsState(v190=True) speaks the 1.9.0 contract as well: `capabilities` and `service_account_subjects` on
/v1/health, the policy field service_account_caps and `policy_revision` / `if_policy_revision`, protected service
accounts (GET / PUT / DELETE /v1/caps/protected-service-accounts), POST /v1/caps/policy/preview, principal_type /
protected / protected_reason on cap rows, and HTTP 409 protected_principal on a direct write to a protected identity.

FakeCapsState(v191=True) adds what the next release brings: the capabilities group_resolution, user_warning_thresholds,
cap_requests and usage_source, `failed_requests` / `provider_metering` on usage rows and facts, cost_basis server_reported,
and /v1/cap-requests with approve / reject / cancel (Idempotency-Key, HTTP 409 when a request was decided already).

Every request is recorded in state.calls as (method, path, query dict) and every write body in state.writes; the
Authorization header is checked and never recorded. Every answer carries X-Request-Id req_NNNN (state.request_ids).
Fault injection: state.fail(status, times=1, retry_after=None, path_prefix="", body=None) queues error answers;
state.delay delays every answer (timeouts); state.redirect_to answers 302 to that URL.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import json
import threading
import time
import urllib.parse

API_KEY = "gcpai_test_key_not_a_secret"
COUNTERS = ("requests", "input_tokens", "output_tokens", "cached_tokens", "total_tokens")
DIMENSION_FIELDS = {"user": "email", "surface": "surface", "project": "project", "model": "model",
                    "client": "client", "location": "location"}


ALL_SERVICES = ("antigravity", "gemini_platform", "gemini_enterprise")
CAPABILITIES_V190 = ("service_account_caps", "policy_preview", "protected_service_accounts", "rule_actions",
                     "rule_metered_services", "service_caps", "group_service_account_action",
                     "project_cap_service_accounts", "block_batch_prediction")
CAPABILITIES_V191 = CAPABILITIES_V190 + ("group_resolution", "user_warning_thresholds", "cap_requests", "usage_source")


def is_sa(email):
    return isinstance(email, str) and not email.startswith("principal://") and \
        email.endswith(".gserviceaccount.com")


def hour(ts):
    """'2026-11-03T05:00:00Z' for a datetime or ISO string."""
    if isinstance(ts, str):
        ts = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")


def fact(email, surface, model, ts, requests=1, input_tokens=0, output_tokens=0, cached_tokens=0, client=None,
         project="demo-project", list_cost=None, traffic=None, failed=0, wtu=0, google_cost=None):
    """One atomic hourly usage slice (the fake aggregates these into facts and user rows). google_cost (USD): the cost
    that Google wrote in the log rows, which is then the cost of the slice; failed: calls that are no usage."""
    if google_cost is not None and list_cost is None:
        list_cost = google_cost
    return {"failed": failed, "wtu": wtu, "google_cost": google_cost, "email": email, "surface": surface, "model": model, "bucket_start": hour(ts), "client": client,
            "project": project, "location": "global", "requests": requests, "input_tokens": input_tokens,
            "output_tokens": output_tokens, "cached_tokens": cached_tokens,
            "total_tokens": input_tokens + output_tokens, "list_cost": list_cost, "traffic": traffic}


class FakeCapsState:
    def __init__(self, api_key=API_KEY, legacy_v1412=False, legacy_reject_surface=False, v190=False,
                 v191=False):
        self.api_key = api_key
        self.v191 = bool(v191)
        self.v190 = bool(v190 or v191)
        self.capabilities = list(CAPABILITIES_V191 if v191 else CAPABILITIES_V190) if self.v190 else None
        self.usage_source = "auto"     # v1.9.1: "logging" = installed without BigQuery
        self.cap_requests = {}         # id -> request
        self.idempotency = {}          # key -> (path, body, answer)
        self.headers_seen = []         # (method, path, Idempotency-Key) of every write
        self.service_account_subjects = True
        self.protected = {}            # registered exact emails -> {"note", ...}
        self.protected_scope_ok = True  # False: the key lacks the scopes for PUT / DELETE (403)
        self.exempt_identities = {}    # project -> [{email, reason, current_spend, currency}]
        self.unmetered = {}            # email -> {kind: calls without a token count}, all in demo-project
        self.preview_reasons = []      # non-empty: determinate false
        self.preview_extra = {}        # overrides merged into the preview answer
        self.legacy_v1412 = bool(legacy_v1412)
        self.legacy_reject_surface = bool(legacy_reject_surface)
        self.lock = threading.Lock()
        self.calls = []
        self.atoms = []           # hourly slices (see fact())
        self.timezone = "UTC"     # Caps workspace.timezone reported in /v1/usage/users range
        self.currency = "USD"
        self.unit_price = {"input": 1.0, "output": 4.0, "cached": 0.25}  # per 1M tokens, every model
        self.token_sources = {"antigravity": "logs", "gemini_platform": "logs", "gemini_enterprise": "requests_only"}
        self.pricing = {"object": "pricing_table", "currency": "USD", "unit": "per_1m_tokens", "fx": None,
                        "pricing_source": {"method": "log_token_counts_x_official_sku_prices",
                                           "billing_export": "not_used"},
                        "data": [{"model": "gemini-3.8-flash", "model_key": "gemini-3.8-flash",
                                  "model_ids": ["gemini-3.8-flash"], "source": "cloud_billing_catalog",
                                  "input": 0.3, "output": 2.5, "cached": 0.03, "cache_write": None,
                                  "tiers": {}, "skus": {}},
                                 {"model": "claude-sonnet-5-5", "model_key": "claude-sonnet-5-5",
                                  "model_ids": ["claude-sonnet-5-5"], "source": "override",
                                  "input": 3.0, "output": 15.0, "cached": None, "cache_write": None,
                                  "tiers": {}, "skus": {}}]}
        self.faults = []
        self.delay = 0.0
        self.redirect_to = None
        self.page_size = None     # force small pages
        self.writes = []
        self.request_seq = 0
        self.request_ids = []     # X-Request-Id of every answer, in order
        # Caps state (S4)
        self.policy = {"cost_cap": 0.0, "token_cap": 0, "request_cap": 0, "currency": "USD", "period": "monthly",
                       "window": "calendar", "reset_timezone": "UTC", "reset_day": 1, "reset_weekday": 0,
                       "reset_time": "00:00", "cycle_days": 30, "cycle_start": "", "enforcement_mode": "manual",
                       "enforcement_backend": "iam_deny", "default_block_services": ["antigravity"],
                       "metered_surfaces": ["antigravity"], "cap_scope": "total", "project_defaults": {},
                       "change_budget_min": 10, "change_budget_ratio": 0.2,
                       "surge_guard_min": 10, "surge_guard_ratio": 0.5}
        if not self.legacy_v1412:
            self.policy["exclude_included_quota"] = False
            self.policy["antigravity_included_quota_values"] = ["REGULAR_QUOTA"]
        if self.v190:
            self.policy["service_account_caps"] = "explicit_only"
            self.policy["block_batch_prediction"] = False   # an upgraded installation; a new one starts with True
        if self.v191:
            self.policy["group_resolution"] = "priority"
            self.policy["user_warning_thresholds"] = [75, 90]
        self.window = ("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z")   # current_window start / end (next reset)
        self.rules = {}
        self.blocks = {}
        self.suspensions = {}
        self.project_caps = {}
        self.managed_projects = {"demo-project"}
        self.hub_project = "demo-project"
        self.scan_all_projects = True
        self.single_user_enabled = not self.legacy_v1412
        self.vertex_logging = {}
        # Groups state (v1.4.9+)
        self.groups_enabled = True
        self.groups = {}
        self.group_caps = {}
        self.group_blocks = {}
        self.google_group_directory = {}   # google_group_email -> list[email] or Exception/str error
        self.audit = []
        self.enforce_bodies = []
        self.credit_per_user_month = 10.0
        self.billing_month = None   # month of /v1/billing/users rows (None: any atom)

    def fail(self, status, times=1, retry_after=None, path_prefix="", body=None, method=None):
        with self.lock:
            for _ in range(times):
                self.faults.append({"status": status, "retry_after": retry_after, "prefix": path_prefix,
                                    "body": body, "method": method.upper() if method else None})

    def take_fault(self, path, method=None):
        m = method.upper() if method else None
        with self.lock:
            for i, f in enumerate(self.faults):
                if path.startswith(f["prefix"]) and (f.get("method") is None or f["method"] == m):
                    return self.faults.pop(i)
        return None

    def count(self, method, path):
        with self.lock:
            return sum(1 for m, p, _ in self.calls if m == method and p == path)

    # -- data views ----------------------------------------------------------------------------------------------
    def _exclude_included(self):
        if self.legacy_v1412:
            return True
        return bool(self.policy.get("exclude_included_quota", False))

    def list_cost(self, rec):
        if rec.get("list_cost") is not None:
            return round(float(rec["list_cost"]), 6)
        p = self.unit_price
        uncached = max(0, rec["input_tokens"] - rec["cached_tokens"])
        return round((uncached * p["input"] + rec["cached_tokens"] * p["cached"] + rec["output_tokens"] * p["output"])
                     / 1e6, 6)

    def metering(self, atoms):
        """failed_requests and provider_metering of a row (v1.9.1), {} before."""
        if not self.v191:
            return {}
        known = [a for a in atoms if a.get("google_cost") is not None]
        return {"failed_requests": sum(a.get("failed") or 0 for a in atoms),
                "provider_metering": {"requests": sum(a["requests"] for a in known),
                                      "total_tokens": sum(a["total_tokens"] for a in known),
                                      "wtu": sum(a.get("wtu") or 0 for a in atoms),
                                      "cost_usd": round(sum(a["google_cost"] for a in known), 6)}}

    def basis_of(self, atoms):
        """cost_basis of a usage fact, as the Caps API reports it."""
        used = [a for a in atoms if a["requests"] or a["total_tokens"]]
        if not used:
            return "no_tokens"
        kinds = {"included_quota" if a.get("traffic") == "included_quota" and self._exclude_included() else
                 "server_reported" if self.v191 and a.get("google_cost") is not None else "official_sku" for a in used}
        return kinds.pop() if len(kinds) == 1 else "mixed"

    def add_request(self, email, requested, reason="Release week", duration="period_end", status="open", current=None):
        rid = "cr_%016x" % (len(self.cap_requests) + 1)
        self.cap_requests[rid] = {
            "object": "cap_request", "id": rid, "email": email, "status": status, "requested": dict(requested),
            "current": dict({"cost_cap": 10.0, "token_cap": 0, "request_cap": 0, "currency": "USD"}, **(current or {})),
            "approved": None, "reason": reason, "duration": duration, "created_at": "2026-11-20T00:00:00Z",
            "created_by": email, "decided_at": None, "decided_by": None, "note": None, "restore_at": None,
            "restore_status": None}
        return rid

    def cost(self, rec):
        if rec.get("traffic") == "included_quota" and self._exclude_included():
            return 0.0
        return self.list_cost(rec)

    def quota_breakdown(self, atoms):
        excl = self._exclude_included()
        inc = {k: 0 for k in COUNTERS}
        ov = {k: 0 for k in COUNTERS}
        inc_list = ov_list = 0.0
        for a in atoms:
            if a.get("surface") != "antigravity":
                continue
            lc = self.list_cost(a)
            if a.get("traffic") == "included_quota":
                for k in COUNTERS:
                    inc[k] += a[k]
                inc_list = round(inc_list + lc, 6)
            else:
                for k in COUNTERS:
                    ov[k] += a[k]
                ov_list = round(ov_list + lc, 6)
        inc_billed = 0.0 if excl else inc_list
        inc_waived = inc_list if excl else 0.0
        return {
            "mode": "overage_only" if excl else "bill_all",
            "exclude_included_quota": excl,
            "included_quota": dict(inc, list_cost=inc_list, billed_cost=inc_billed, waived_cost=inc_waived),
            "overage": dict(ov, list_cost=ov_list, billed_cost=ov_list),
        }

    def window_atoms(self, start=None, end=None, email=None, surface=None, model=None):
        out = []
        for a in self.atoms:
            ts = a["bucket_start"]
            if start and ts < start:
                continue
            if end and ts >= end:
                continue
            if email and a["email"] != email:
                continue
            if surface and surface != "all" and a["surface"] != surface:
                continue
            if model and a["model"] != model:
                continue
            out.append(a)
        return out

    def user_rows(self, atoms):
        users = {}
        for a in atoms:
            if not a["email"]:
                continue
            u = users.setdefault(a["email"], {"email": a["email"], "uid": "caps-uid-not-acp", "principal_type": "service_account" if is_sa(a["email"]) else "user",
                                              "by_model": {}, "by_surface": {}, "by_project": {}, "projects": set(),
                                              "last_active": None, **{k: 0 for k in COUNTERS}})
            for k in COUNTERS:
                u[k] += a[k]
            m = u["by_model"].setdefault((a["model"], a["surface"]), {"model": a["model"], "surface": a["surface"],
                                                                       "publisher": None, "by_traffic": {},
                                                                       "_billable_cost": 0.0,
                                                                       **{k: 0 for k in COUNTERS}})
            s = u["by_surface"].setdefault(a["surface"], {k: 0 for k in COUNTERS})
            proj = a.get("project") or "demo-project"
            u["projects"].add(proj)
            pr = u["by_project"].setdefault(proj, {"project": proj, "estimated_cost": 0.0, **{k: 0 for k in COUNTERS}})
            acost = self.cost(a)
            for k in COUNTERS:
                m[k] += a[k]
                s[k] += a[k]
                pr[k] += a[k]
            m["_billable_cost"] = round(m["_billable_cost"] + acost, 6)
            pr["estimated_cost"] = round(pr["estimated_cost"] + acost, 6)
            tkey = a.get("traffic")
            if tkey:
                tb = m["by_traffic"].setdefault(tkey, {k: 0 for k in COUNTERS})
                for k in COUNTERS:
                    tb[k] += a[k]
            elif a.get("surface") == "antigravity" and not self.legacy_v1412:
                tb = m["by_traffic"].setdefault("overage", {k: 0 for k in COUNTERS})
                for k in COUNTERS:
                    tb[k] += a[k]
            if u["last_active"] is None or a["bucket_start"] > u["last_active"]:
                u["last_active"] = a["bucket_start"]
        rows = []
        excl = self._exclude_included()
        for u in users.values():
            models = []
            for m in u["by_model"].values():
                bt = m.pop("by_traffic")
                bcost = m.pop("_billable_cost")
                if excl and bt and set(bt) == {"included_quota"}:
                    basis = "included_quota"
                elif excl and bt and "included_quota" in bt:
                    basis = "mixed"
                else:
                    basis = "official_sku"
                own = [a for a in atoms if (a["email"], a["model"], a["surface"]) == (u["email"], m["model"], m["surface"])]
                used = [a for a in own if a["requests"]]
                if self.v191 and used and basis == "official_sku" and all(a.get("google_cost") is not None for a in used):
                    basis = "server_reported"
                elif self.v191 and not used:
                    basis = "no_tokens"
                m = dict(m, estimated_cost=bcost, cost_partial=False, cost_basis=basis, by_traffic=bt, **self.metering(own))
                models.append(m)
            models.sort(key=lambda r: (-r["estimated_cost"], r["model"]))
            cost = round(sum(m["estimated_cost"] for m in models), 6)
            projs = sorted(u["projects"]) or ["demo-project"]
            by_proj = sorted(u["by_project"].values(), key=lambda x: x["project"])
            row = dict(u, by_model=models, surfaces=sorted(u["by_surface"]), estimated_cost=cost,
                       cost_partial=False, currency=self.currency, projects=projs,
                       multi_project=len(projs) > 1, by_project=by_proj)
            if not self.legacy_v1412:
                mine = [a for a in atoms if a["email"] == u["email"]]
                row["quota_breakdown"] = self.quota_breakdown(mine)
                row.update(self.metering(mine))
            rows.append(row)
        rows.sort(key=lambda r: (-r["estimated_cost"], r["email"]))
        return rows

    # -- groups helpers ------------------------------------------------------------------------------------------
    def group_view(self, gid):
        g = self.groups[gid]
        members = sorted(set(g.get("members") or ()))
        synced = sorted(set(g.get("synced_members") or ()))
        excluded = sorted(set(g.get("excluded") or ()))
        effective = sorted((set(members) | set(synced)) - set(excluded))
        return {
            "object": "group",
            "id": gid,
            "name": g.get("name") or gid,
            "description": g.get("description") or "",
            "priority": int(g.get("priority", 100)),
            "members": members,
            "google_group": g.get("google_group"),
            "synced_members": synced,
            "synced_at": g.get("synced_at"),
            "sync_error": g.get("sync_error"),
            "excluded": excluded,
            "effective_members": effective,
            "member_count": len(effective),
            "cap_rule": self.group_caps.get(gid),
            "block": self.group_blocks.get(gid),
            "model_rule": None,
            "created_at": g.get("created_at") or "2026-11-01T00:00:00Z",
            "updated_at": g.get("updated_at") or "2026-11-20T00:00:00Z",
            "updated_by": "key:acp-bff",
        }

    def ordered_groups(self):
        views = [self.group_view(gid) for gid in self.groups]
        views.sort(key=lambda v: (v["priority"], v["id"]))
        return views

    def _eval_triplet(self, u, c, t, r):
        reasons, ratios = [], [0.0]
        if t:
            ratios.append(u["total_tokens"] / float(t))
            if u["total_tokens"] >= t:
                reasons.append("tokens")
        if r:
            ratios.append(u["requests"] / float(r))
            if u["requests"] >= r:
                reasons.append("requests")
        if c:
            ratios.append(u["estimated_cost"] / float(c))
            if u["estimated_cost"] >= c:
                reasons.append("cost")
        return reasons, max(ratios)

    def _compare_to_default(self, c, t, r, status, rule, winning_grule):
        if status == "blocked":
            return "blocked"
        eff_rule = rule or winning_grule
        if isinstance(eff_rule, dict) and eff_rule.get("type") == "allow":
            return "exempt"
        if isinstance(eff_rule, dict) and eff_rule.get("type") == "block":
            return "blocked"
        raised = lowered = False
        for eff_v, def_v in ((c, self.policy["cost_cap"]), (t, self.policy["token_cap"]), (r, self.policy["request_cap"])):
            eff = float(eff_v or 0.0)
            df = float(def_v or 0.0)
            if df <= 0 and eff <= 0:
                continue
            if df <= 0 and eff > 0:
                lowered = True
            elif df > 0 and eff <= 0:
                raised = True
            elif eff > df + 1e-9:
                raised = True
            elif eff < df - 1e-9:
                lowered = True
        if raised and lowered:
            return "mixed"
        if raised:
            return "raised"
        if lowered:
            return "lowered"
        return "same"

    def group_cap_rows(self, include_members=True):
        metered = set(self.policy.get("metered_surfaces") or ["antigravity"])
        atoms = [a for a in self.window_atoms(self.window[0], self.window[1]) if a["surface"] in metered]
        usage = {u["email"]: u for u in self.user_rows(atoms)}
        cap_by_email = {r["email"]: r for r in self.cap_rows(_from_group_caps=True)} if include_members else {}
        out = []
        for g in self.ordered_groups():
            gid = g["id"]
            rule = self.group_caps.get(gid)
            blk = self.group_blocks.get(gid)
            eff = g["effective_members"]
            eff_set = set(eff)
            g_atoms = [a for a in atoms if a["email"] in eff_set]
            pooled = {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
                      "total_tokens": 0, "estimated_cost": 0.0}
            for e in eff:
                cr = cap_by_email.get(e)
                u = (cr.get("usage") if isinstance(cr, dict) else None) or usage.get(e)
                if not u:
                    continue
                for k in COUNTERS:
                    pooled[k] += u.get(k) or 0
                pooled["estimated_cost"] = round(pooled["estimated_cost"] + (u.get("estimated_cost") or 0.0), 6)
            pool = (rule or {}).get("pool") if isinstance(rule, dict) else None
            over_cap = None
            util = None
            limit_out = None
            if isinstance(rule, dict) and rule.get("type") == "limit":
                c, t, r = rule.get("cost_cap"), rule.get("token_cap"), rule.get("request_cap")
                limit_out = {"cost_cap": c, "token_cap": t, "request_cap": r, "currency": self.currency}
                if pool == "shared":
                    reasons, ratio = self._eval_triplet(pooled, c or 0, t or 0, r or 0)
                    over_cap = bool(reasons)
                    util = round(ratio * 100.0, 2)
            members_out = []
            if include_members:
                for e in eff:
                    cr = cap_by_email.get(e)
                    if cr:
                        m_entry = {
                            "email": e,
                            "status": cr["status"],
                            "rule_source": cr["rule_source"],
                            "utilization_pct": cr["utilization_pct"],
                            "estimated_cost": (cr.get("usage") or {}).get("estimated_cost"),
                        }
                        if not self.legacy_v1412:
                            m_entry["effective_source"] = cr.get("effective_source", "policy")
                            m_entry["compared_to_default"] = cr.get("compared_to_default", "same")
                        if self.v190:
                            m_entry["principal_type"] = cr.get("principal_type")
                            m_entry["protected"] = bool(cr.get("protected"))
                            m_entry["on_limit"] = cr.get("on_limit")
                        members_out.append(m_entry)
            row = {
                "object": "group_cap",
                "group": gid,
                "name": g["name"],
                "priority": g["priority"],
                "rule": rule,
                "block": blk,
                "pool": pool,
                "member_count": len(eff),
                "member_status": {"active": len(eff), "over_cap": 0, "suspended": 0, "blocked": len(eff) if blk else 0},
                "usage": dict(pooled, currency=self.currency, cost_partial=False),
                "limit": limit_out,
                "remaining": None,
                "utilization_pct": util,
                "over_cap": over_cap,
                "over_projects": [],
                "members": members_out,
                "period": {"start": self.window[0], "end": self.window[1]},
            }
            if not self.legacy_v1412:
                row["quota_breakdown"] = self.quota_breakdown(g_atoms)
            out.append(row)
        return out

    # -- caps state ----------------------------------------------------------------------------------------------
    def unmetered_view(self, emails):
        kinds = {}
        for email in emails:
            for kind, n in (self.unmetered.get(email) or {}).items():
                kinds[kind] = kinds.get(kind, 0) + n
        total = sum(kinds.values())
        return {"total": total, "by_type": kinds, "by_project": {"demo-project": total} if total else {}}

    def policy_revision(self):
        raw = json.dumps(self.policy, sort_keys=True)
        return "rev-%s" % hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]

    def policy_view(self):
        out = dict(self.policy, object="cap_policy",
                   current_window={"start": self.window[0], "end": self.window[1], "next_reset": self.window[1]})
        if self.v190:
            out["policy_revision"] = self.policy_revision()
        return out

    # -- protected identities and the policy preview (v1.9.0) ------------------------------------------------------
    def builtin_protected(self):
        hub = sorted(self.managed_projects)[0] if self.managed_projects else "demo-project"
        return {"ai-usage-caps-api@%s.iam.gserviceaccount.com" % hub: "caps_control_plane",
                "ai-usage-caps-enforcer@%s.iam.gserviceaccount.com" % hub: "caps_control_plane"}

    def protected_reason(self, email):
        if not self.v190 or not is_sa(email):
            return None
        if email in self.builtin_protected():
            return self.builtin_protected()[email]
        if email.startswith("service-") and "@gcp-sa-" in email:
            return "google_managed_service_agent"
        return "registered" if email in self.protected else None

    def protected_rows(self):
        rows = [{"email": e, "source": "builtin", "reason": r, "note": None, "updated_at": None, "updated_by": None}
                for e, r in sorted(self.builtin_protected().items())]
        rows += [dict(rec, email=e, source="registered", reason="registered")
                 for e, rec in sorted(self.protected.items())]
        return rows

    def on_limit(self, email, rule):
        """What reaching the cap does: the rule's own action; else the enforcement mode for people, for a service
        account named by an older rule and with service_account_caps=inherit; else an alert only."""
        by_mode = "block" if self.policy.get("enforcement_mode") == "auto" else "review"
        named = isinstance(rule, dict) and rule.get("type") == "limit"
        if named and rule.get("on_limit"):
            return rule["on_limit"]
        if is_sa(email) and not named and self.policy.get("service_account_caps") != "inherit":
            return "notify"
        return by_mode

    def held_by_policy(self, row):
        """Whether the enforcement cycle would suspend a cap row that has nothing in effect yet."""
        return row["status"] == "over_cap" and not row.get("protected") and row.get("on_limit") == "block"

    def confirmation(self, emails):
        out = []
        for email in emails:
            mine = [a for a in self.atoms if a["email"] == email]
            out.append({"email": email, "projects": sorted({a["project"] for a in mine}),
                        "requests_24h": sum(a["requests"] for a in mine) if mine else None,
                        "last_used": max((a["bucket_start"] for a in mine), default=None)})
        return {"service_accounts": out, "telemetry": "ok", "applies_to_future_service_accounts": False}

    def preview(self, body):
        """The answer for policy fields and / or one rule `change`, evaluated on copies: nothing is stored."""
        body = dict(body)
        change = body.pop("change", None)
        kept = self.rules, self.group_caps, self.blocks
        base = {r["email"] for r in self.cap_rows() if self.held_by_policy(r)}
        self.rules, self.group_caps, self.blocks = dict(self.rules), dict(self.group_caps), dict(self.blocks)
        projects, extra = [], {}
        try:
            if change:
                projects, extra = self._apply_change(change)
            out = self._preview(body)
        finally:
            self.rules, self.group_caps, self.blocks = kept
        for name in ("would_suspend", "would_extend"):
            for row in out[name]:
                row["caused_by_change"] = not change or row["email"] not in base
        out.update(would_block_projects=projects, **extra)
        out.update(self.preview_extra)
        return out

    def _apply_change(self, change):
        target, ident, method, rule = change["target"], change["id"], change["method"], dict(change.get("body") or {})
        if target in ("user", "group", "group_delete"):
            store = self.rules if target == "user" else self.group_caps
            if target in ("group", "group_delete") and ident not in self.groups:
                raise KeyError(ident)
            if method == "DELETE":
                store.pop(ident, None)
                return [], {}
            rule["type"] = rule.get("type") or "limit"
            if target == "user" and is_sa(ident) and rule["type"] == "limit":
                rule.setdefault("on_limit", "notify")
            store[ident] = rule
            asks = target == "user" and is_sa(ident) and "block" in (rule["type"], rule.get("on_limit"))
            return [], {"confirmation": dict(self.confirmation([ident]), required=True, what="rule")} if asks else {}
        if target == "project" and rule.get("action") == "hard_cap":
            services = rule.get("services") or list(ALL_SERVICES)
            spent = sum(u["estimated_cost"] for u in self.user_rows(
                [a for a in self.window_atoms(self.window[0], self.window[1])
                 if a["project"] == ident and a["surface"] in services]))
            if spent >= float(rule.get("amount") or 0):
                return [{"project": ident, "services": services, "amount": rule.get("amount"),
                         "currency": rule.get("currency"), "current_spend": round(spent, 6), "caused_by_change": True}], {}
        return [], {}

    def _preview(self, body):
        saved = self.policy
        before = {r["email"]: r for r in self.cap_rows()}
        self.policy = dict(saved, **body)
        try:
            after = {r["email"]: r for r in self.cap_rows()}
            enforcing = self.policy.get("enforcement_backend") != "notify_only"
        finally:
            self.policy = saved

        def kind(email):
            return "service_account" if is_sa(email) else ("workforce" if email.startswith("principal://") else "user")
        suspend = [{"email": e, "uid": "caps-uid-not-acp", "principal_type": kind(e),
                    "projects": [p["project"] for p in r["projects"]],
                    "services": list((self.rules.get(e) or {}).get("metered_services") or
                                     dict(saved, **body)["default_block_services"]),
                    "cost": r["usage"]["estimated_cost"], "limit": r["limit"]["cost_cap"], "currency": self.currency}
                   for e, r in sorted(after.items()) if enforcing and self.held_by_policy(r)]
        restore = [{"email": e, "uid": "caps-uid-not-acp", "principal_type": kind(e)}
                   for e, r in sorted(after.items()) if r["status"] == "suspended" and not r["over_cap"]]
        added = [x for x in dict(saved, **body)["default_block_services"] if x not in saved["default_block_services"]]
        extend = [{"email": e, "uid": "caps-uid-not-acp", "principal_type": kind(e), "added_services": added}
                  for e, r in sorted(after.items()) if added and r["status"] == "suspended"]
        skipped = [{"email": e, "reason": r["protected_reason"]} for e, r in sorted(after.items())
                   if r.get("protected") and r["over_cap"]]

        def counts(rows):
            return {k: sum(1 for x in rows if x["principal_type"] == k) for k in ("user", "service_account", "workforce")}
        out = {"object": "policy_preview", "determinate": not self.preview_reasons, "reasons": list(self.preview_reasons),
               "enforcement_mode": dict(saved, **body)["enforcement_mode"], "policy_revision": self.policy_revision(),
               "counts": {"suspend": counts(suspend), "restore": counts(restore), "protected_skipped": len(skipped)},
               "would_suspend": suspend, "would_restore": restore, "would_extend": extend, "deferred": [], "held": [],
               "review": [], "protected_skipped": skipped, "truncated": False, "already_over": sorted(before)[:0]}
        return out

    def cap_rows(self, _from_group_caps=False, extra_emails=()):
        metered = set(self.policy.get("metered_surfaces") or ["antigravity"])
        atoms = [a for a in self.window_atoms(self.window[0], self.window[1]) if a["surface"] in metered]
        usage = {u["email"]: u for u in self.user_rows(atoms)}
        ordered = self.ordered_groups()
        groups_by_id = {g["id"]: g for g in ordered}
        gcap_map = {} if _from_group_caps else {gc["group"]: gc for gc in self.group_cap_rows(include_members=False)}
        member_groups = {}
        for g in ordered:
            for e in g["effective_members"]:
                member_groups.setdefault(e, []).append(g)
        grp_blocked_members = {e for g in ordered if g["id"] in self.group_blocks for e in g["effective_members"]}
        people = sorted(set(usage) | set(self.rules) | set(self.blocks) | set(self.suspensions)
                        | grp_blocked_members | set(extra_emails))
        cap_scope = self.policy.get("cap_scope") or "total"
        rows = []
        for email in people:
            u = usage.get(email) or {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
                                     "total_tokens": 0, "estimated_cost": 0.0, "last_active": None,
                                     "by_project": [], "projects": [], "multi_project": False}
            rule = self.rules.get(email)
            if self.v190 and (rule or {}).get("metered_services"):   # the rule counts its own services
                own = [a for a in self.window_atoms(self.window[0], self.window[1])
                       if a["email"] == email and a["surface"] in rule["metered_services"]]
                u = {r["email"]: r for r in self.user_rows(own)}.get(email) or dict(
                    u, requests=0, input_tokens=0, output_tokens=0, cached_tokens=0, total_tokens=0, estimated_cost=0.0)
            u_groups = member_groups.get(email) or []
            u_gids = [g["id"] for g in u_groups]
            shared_pools = [g["id"] for g in u_groups
                            if isinstance(self.group_caps.get(g["id"]), dict)
                            and self.group_caps[g["id"]].get("pool") == "shared"]
            # Resolution order: user rule > lowest-priority group rule > global policy
            winning_group = None
            winning_grule = None
            if not rule:
                for g in u_groups:
                    gr = self.group_caps.get(g["id"])
                    if isinstance(gr, dict) and gr.get("pool") != "shared":
                        winning_group, winning_grule = g["id"], gr
                        break
            effective_rule = rule or winning_grule
            rule_source = "user" if rule else (("group:%s" % winning_group) if winning_group else "policy")
            limit_rule = effective_rule if (effective_rule and effective_rule.get("type") == "limit") else {}
            defaults = self.policy
            c = limit_rule.get("cost_cap") if limit_rule.get("cost_cap") is not None else defaults["cost_cap"]
            t = limit_rule.get("token_cap") if limit_rule.get("token_cap") is not None else defaults["token_cap"]
            r = limit_rule.get("request_cap") if limit_rule.get("request_cap") is not None else defaults["request_cap"]
            eff_scope = (effective_rule or {}).get("scope") or cap_scope
            rule_pcaps = (limit_rule.get("project_caps") if isinstance(limit_rule.get("project_caps"), dict) else {})

            proj_statuses = []
            over_projects = []
            if (eff_scope == "per_project" or rule_pcaps) and u.get("by_project"):
                reasons = []
                max_ratio = 0.0
                for pr in u["by_project"]:
                    pid = pr["project"]
                    pc = rule_pcaps.get(pid) if isinstance(rule_pcaps.get(pid), dict) else None
                    pc_c = pc.get("cost_cap") if (pc and pc.get("cost_cap") is not None) else c
                    pc_t = pc.get("token_cap") if (pc and pc.get("token_cap") is not None) else t
                    pc_r = pc.get("request_cap") if (pc and pc.get("request_cap") is not None) else r
                    preas, prat = self._eval_triplet(pr, pc_c, pc_t, pc_r)
                    max_ratio = max(max_ratio, prat)
                    if preas:
                        over_projects.append(pid)
                        for x in preas:
                            if x not in reasons:
                                reasons.append(x)
                    lim_src = ("user_project_cap" if (pc and rule) else
                               ("group_project_cap" if (pc and winning_group) else "per_project_scope"))
                    proj_statuses.append({
                        "project": pid, "status": "over_cap" if preas else "active",
                        "over_cap": bool(preas), "over_cap_reasons": preas,
                        "utilization_pct": round(prat * 100.0, 2),
                        "limit": {"cost_cap": pc_c or None, "token_cap": pc_t or None, "request_cap": pc_r or None,
                                  "currency": self.currency, "source": lim_src},
                        "usage": pr,
                        "remaining": None, "blocked_services": [], "enforcement_status": "none",
                    })
                ratio = max_ratio
                over_scope = over_projects if over_projects else None
            else:
                reasons, ratio = self._eval_triplet(u, c, t, r)
                for pr in u.get("by_project") or ():
                    proj_statuses.append({
                        "project": pr["project"], "status": "active", "over_cap": False, "over_cap_reasons": [],
                        "utilization_pct": None, "limit": None, "usage": pr, "remaining": None,
                        "blocked_services": [], "enforcement_status": "none",
                    })
                over_scope = "all" if reasons else None

            # Shared pool caps apply in addition (unless user has explicit allow)
            if not (rule and rule.get("type") == "allow"):
                for sp_id in shared_pools:
                    gc = gcap_map.get(sp_id)
                    if gc and gc.get("over_cap"):
                        reasons.append("group:%s" % sp_id)
                        ratio = max(ratio, float(gc.get("utilization_pct") or 100.0) / 100.0)
                        if over_scope is None:
                            over_scope = "all"

            over = bool(reasons)
            blk = self.blocks.get(email)
            grp_blk_id = next((g["id"] for g in u_groups if self.group_blocks.get(g["id"])), None)
            susp = self.suspensions.get(email)
            restore_at, source = None, None
            user_allow = bool(rule and rule.get("type") == "allow")
            group_allow = bool(not rule and winning_grule and winning_grule.get("type") == "allow")
            if blk is not None or (rule and rule.get("type") == "block"):
                status = "blocked"
                source = "manual" if blk is not None else "rule"
                restore_at = (blk or {}).get("until")
            elif not user_allow and (grp_blk_id is not None or (winning_grule and winning_grule.get("type") == "block")):
                status = "blocked"
                source = "group:%s" % (grp_blk_id or winning_group)
                restore_at = (self.group_blocks.get(grp_blk_id) or {}).get("until")
            elif susp is not None:
                status, source, restore_at = "suspended", "auto_cap", susp.get("until") or self.window[1]
            elif over and not (user_allow or group_allow):
                status = "over_cap"
            else:
                status = "active"
            row_out = {"email": email, "uid": "caps-uid-not-acp", "status": status, "block_source": source,
                       "over_cap": over, "over_cap_reasons": reasons,
                       "over_scope": over_scope, "cap_scope": eff_scope,
                       "multi_project": bool(u.get("multi_project")),
                       "rule_source": rule_source, "groups": u_gids, "group_pools": shared_pools,
                       "utilization_pct": round(ratio * 100.0, 2),
                       "limit": {"cost_cap": c or None, "token_cap": t or None, "request_cap": r or None,
                                 "currency": self.currency},
                       "usage": {"requests": u["requests"], "input_tokens": u["input_tokens"],
                                 "output_tokens": u["output_tokens"], "cached_tokens": u["cached_tokens"],
                                 "total_tokens": u["total_tokens"], "estimated_cost": u["estimated_cost"],
                                 "cost_partial": False, "currency": self.currency,
                                 "last_active": u.get("last_active")},
                       "restore_at": restore_at, "rule": rule, "projects": proj_statuses, "blocked_services":
                       list(self.policy["default_block_services"]) if status in ("blocked", "suspended") else [],
                       "enforcement_status": "enforced" if status in ("blocked", "suspended") else "none"}
            if not self.legacy_v1412:
                eff_src = "user" if (rule or source in ("manual", "rule")) else (
                    "group" if (winning_group or (source and source.startswith("group:"))) else "policy"
                )
                mg_id = (source.split(":", 1)[1] if (source and source.startswith("group:")) else winning_group) if eff_src == "group" else None
                mg = groups_by_id.get(mg_id) if mg_id else None
                row_out["effective_source"] = eff_src
                row_out["matched_group_id"] = mg_id
                row_out["matched_group_name"] = mg["name"] if mg else None
                row_out["matched_group_priority"] = mg["priority"] if mg else None
                row_out["compared_to_default"] = self._compare_to_default(c, t, r, status, rule, winning_grule)
                row_out["quota_breakdown"] = u.get("quota_breakdown") or self.quota_breakdown([])
            if self.v190:
                reason = self.protected_reason(email)
                row_out["principal_type"] = "service_account" if is_sa(email) else (
                    "workforce" if email.startswith("principal://") else "user")
                row_out["protected"] = bool(reason)
                row_out["protected_reason"] = reason
                if (rule or {}).get("confirmation_pending"):
                    row_out["confirmation_pending"] = True
                row_out["unmetered_requests"] = self.unmetered_view([email])
                row_out["amount_incomplete"] = bool(row_out["unmetered_requests"]["total"])
                row_out["on_limit"] = self.on_limit(email, rule)
                row_out["limit_actions"] = {"cost_cap": {"on_limit": row_out["on_limit"], "source": rule_source}}
                row_out["metered_services"] = (rule or {}).get("metered_services") or sorted(metered)
                row_out["unapplied_services"] = []
            rows.append(row_out)
        return rows

    def single_cap_row(self, email):
        norm = str(email or "").strip().lower()
        for r in self.cap_rows(extra_emails=(norm,)):
            if r["email"] == norm:
                return r
        return None

    def user_projects_view(self, email, start=None, end=None, project=None):
        norm = str(email or "").strip().lower()
        lo = "%sT00:00:00Z" % start if start else None
        hi = (dt.date.fromisoformat(end) + dt.timedelta(days=1)).isoformat() + "T00:00:00Z" if end else None
        atoms = self.window_atoms(lo, hi, email=norm)
        if project and project != "all":
            atoms = [a for a in atoms if a.get("project") == project]
        cap_row = self.single_cap_row(norm) or {}
        cap_by_proj = {p["project"]: p for p in (cap_row.get("projects") or ()) if isinstance(p, dict)}
        by_proj_atoms = {}
        for a in atoms:
            pid = a.get("project") or "demo-project"
            by_proj_atoms.setdefault(pid, []).append(a)
        pids = sorted(set(by_proj_atoms) | set(cap_by_proj))
        if project and project != "all":
            pids = [p for p in pids if p == project]
        entries = []
        for pid in pids:
            patoms = by_proj_atoms.get(pid, [])
            urows = self.user_rows(patoms)
            urow = urows[0] if urows else {"requests": 0, "total_tokens": 0, "estimated_cost": 0.0, "by_model": []}
            cp = cap_by_proj.get(pid)
            entry = {
                "project": pid,
                "managed": pid in self.managed_projects,
                "used": bool(patoms),
                "requests": urow["requests"],
                "total_tokens": urow["total_tokens"],
                "estimated_cost": urow["estimated_cost"],
                "models": urow.get("by_model") or [],
                "cap": cp,
            }
            if not self.legacy_v1412:
                entry["quota_breakdown"] = self.quota_breakdown(patoms)
            entries.append(entry)
        out = {
            "object": "user_projects",
            "email": norm,
            "uid": "caps-uid-not-acp",
            "multi_project": len(entries) > 1,
            "currency": self.currency,
            "range": {"start": start, "end": end, "granularity": "day", "timezone": self.timezone},
            "data": entries,
            "telemetry": {"token_sources": dict(self.token_sources), "degraded_sources": []},
        }
        if not self.legacy_v1412:
            out["quota_breakdown"] = self.quota_breakdown(atoms)
        return out

    def user_groups_view(self, email):
        norm = str(email or "").strip().lower()
        ordered = self.ordered_groups()
        cap_row = self.single_cap_row(norm) or {}
        member_of = [g for g in ordered if norm in g["effective_members"]]
        excluded_from = [g["id"] for g in ordered if norm in g["excluded"]]
        shared_pools = [g["id"] for g in member_of
                        if isinstance(self.group_caps.get(g["id"]), dict)
                        and self.group_caps[g["id"]].get("pool") == "shared"]
        out = {
            "object": "user_groups",
            "email": norm,
            "groups": member_of,
            "excluded_from": excluded_from,
            "effective_cap_rule_source": cap_row.get("rule_source") or "policy",
            "effective_block_source": cap_row.get("block_source"),
            "shared_pools": shared_pools,
        }
        if not self.legacy_v1412:
            out["effective_source"] = cap_row.get("effective_source") or "policy"
            out["matched_group_id"] = cap_row.get("matched_group_id")
            out["matched_group_name"] = cap_row.get("matched_group_name")
            out["matched_group_priority"] = cap_row.get("matched_group_priority")
            out["compared_to_default"] = cap_row.get("compared_to_default") or "same"
        return out

    def billing_rows(self, month=None, surface=None, project=None):
        atoms = [a for a in self.atoms if a["email"] and (not month or a["bucket_start"][:7] == month)]
        if project and project != "all":
            atoms = [a for a in atoms if a.get("project") == project]
        if not self.legacy_v1412 and surface and surface != "all":
            atoms = [a for a in atoms if a["surface"] == surface]
        excl = self._exclude_included()
        out = []
        for u in self.user_rows(atoms):
            if not u["requests"] and not u["total_tokens"]:
                continue    # only failed calls: the Caps API has nothing to bill
            mine = [a for a in atoms if a["email"] == u["email"]]
            has_waived_inc = excl and any(a.get("surface") == "antigravity" and a.get("traffic") == "included_quota"
                                          and a.get("total_tokens", 0) > 0 for a in mine)
            gemini_agy = sum(self.cost(a) for a in mine if a["surface"] == "antigravity"
                             and a["model"].startswith("gemini"))
            cost = round(u["estimated_cost"], 2)
            credit = 0.0 if has_waived_inc else round(min(gemini_agy, self.credit_per_user_month), 2)
            projects = {}
            for a in mine:
                p = projects.setdefault(a["project"], {"project": a["project"], "requests": 0, "total_tokens": 0,
                                                       "cost": 0.0, "_by_surface": {}})
                p["requests"] += a["requests"]
                p["total_tokens"] += a["total_tokens"]
                acost = self.cost(a)
                p["cost"] = round(p["cost"] + acost, 6)
                bs = p["_by_surface"].setdefault(a["surface"], {"requests": 0, "total_tokens": 0, "cost": 0.0})
                bs["requests"] += a["requests"]
                bs["total_tokens"] += a["total_tokens"]
                bs["cost"] = round(bs["cost"] + acost, 6)
            proj_out = []
            for p in sorted(projects.values(), key=lambda x: x["project"]):
                bs_raw = p.pop("_by_surface")
                p["credit"] = round(credit * (p["cost"] / u["estimated_cost"]), 2) if u["estimated_cost"] else 0.0
                p["chargeable"] = round(max(0.0, p["cost"] - p["credit"]), 2)
                p["cost"] = round(p["cost"], 2)
                if not self.legacy_v1412:
                    p["by_surface"] = {sk: {"requests": sv["requests"], "total_tokens": sv["total_tokens"],
                                            "cost": round(sv["cost"], 2)} for sk, sv in sorted(bs_raw.items())}
                proj_out.append(p)
            row = {"email": u["email"], "uid": "caps-uid-not-acp", "requests": u["requests"],
                   "input_tokens": u["input_tokens"], "output_tokens": u["output_tokens"],
                   "cached_tokens": u["cached_tokens"], "total_tokens": u["total_tokens"], "cost": cost,
                   "cost_partial": False, "credit_applied": credit, "chargeable": round(max(0.0, cost - credit), 2),
                   "projects": proj_out, "by_model": u["by_model"]}
            if not self.legacy_v1412:
                row["quota_breakdown"] = self.quota_breakdown(mine)
            out.append(row)
        return out

    def facts(self, atoms, group_by, granularity):
        groups = {}
        group_atoms = {}
        for a in atoms:
            bucket = a["bucket_start"] if granularity == "hour" else a["bucket_start"][:10] + "T00:00:00Z"
            dims = tuple((d, a.get(DIMENSION_FIELDS[d])) for d in group_by if d in DIMENSION_FIELDS)
            key = (bucket,) + dims
            g = groups.get(key)
            if g is None:
                g = {"object": "usage_fact", "fact_id": "f%08d" % len(groups), "revision": "r1",
                     "bucket_start": bucket, "granularity": granularity, **{k: 0 for k in COUNTERS},
                     "list_cost": 0.0, "cost_partial": False, "currency": self.currency}
                for d, v in dims:
                    g[DIMENSION_FIELDS[d]] = v
                groups[key] = g
                group_atoms[key] = []
            group_atoms[key].append(a)
            for k in COUNTERS:
                g[k] += a[k]
            g["list_cost"] = round(g["list_cost"] + self.cost(a), 6)
        out = []
        for k in sorted(groups, key=lambda k: tuple(str(x) for x in k)):
            g = groups[k]
            g.update(self.metering(group_atoms[k]))
            g["cost_basis"] = self.basis_of(group_atoms[k])
            if not self.legacy_v1412:
                ga = [a for a in group_atoms[k] if a.get("surface") == "antigravity"]
                if ga:
                    traffics = {"included_quota" if a.get("traffic") == "included_quota" else "overage" for a in ga}
                    g["quota_type"] = next(iter(traffics)) if len(traffics) == 1 else "mixed"
                    g["quota_breakdown"] = self.quota_breakdown(ga)
                else:
                    g["quota_type"] = None
                    g["quota_breakdown"] = None
            out.append(g)
        return out


def _page(items, query, default_limit, page_size=None):
    limit = int((query.get("limit") or [default_limit])[0])
    if page_size:
        limit = min(limit, page_size)
    offset = int((query.get("cursor") or ["0"])[0])
    chunk = items[offset:offset + limit]
    more = offset + limit < len(items)
    return chunk, more, (str(offset + limit) if more else None)


def start_fake_caps(state=None):
    """Starts the fake on 127.0.0.1:<free port>. Returns (server, state, base_url); call server.shutdown()."""
    state = state or FakeCapsState()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002  pylint: disable=redefined-builtin
            return

        def _send(self, status, data, headers=None):
            raw = json.dumps(data).encode("utf-8")
            with state.lock:
                state.request_seq += 1
                rid = "req_%04d" % state.request_seq
                state.request_ids.append(rid)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Request-Id", rid)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _error(self, status, code, message, headers=None):
            self._send(status, {"error": {"type": "api_error", "code": code, "message": message}}, headers)

        def _begin(self, method):
            parsed = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(parsed.query)
            path = urllib.parse.unquote(parsed.path)
            with state.lock:
                state.calls.append((method, parsed.path, {k: v[0] for k, v in query.items()}))
            if state.delay:
                time.sleep(state.delay)
            if self.headers.get("Authorization") != "Bearer %s" % state.api_key:
                self._error(401, "unauthorized", "Invalid API key.")
                return None
            if state.redirect_to:
                self.send_response(302)
                self.send_header("Location", state.redirect_to)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            fault = state.take_fault(parsed.path, method)
            if fault is not None:
                headers = {"Retry-After": str(fault["retry_after"])} if fault["retry_after"] is not None else None
                if fault["body"] is not None:
                    raw = fault["body"].encode("utf-8")
                    self.send_response(fault["status"])
                    self.send_header("Content-Length", str(len(raw)))
                    for k, v in (headers or {}).items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self._error(fault["status"], "injected_%d" % fault["status"], "Injected failure.", headers)
                return None
            return path, query

        def do_GET(self):  # noqa: N802
            begun = self._begin("GET")
            if begun is None:
                return
            path, query = begun
            q = {k: v[0] for k, v in query.items()}
            if path == "/v1/health":
                payload = {"status": "ok", "service": "gcp-ai-usage-caps-api",
                           "version": "1.4.12" if state.legacy_v1412 else ("1.9.0" if state.v190 else "1.5.0")}
                if state.capabilities is not None:
                    payload["capabilities"] = list(state.capabilities)
                    payload["service_account_subjects"] = bool(state.service_account_subjects)
                if state.v191:
                    payload.update(version="1.9.1", usage_source=state.usage_source)
                if not state.legacy_v1412:
                    hub = sorted(state.managed_projects)[0] if state.managed_projects else "demo-project"
                    payload["workspace_configured"] = True
                    payload["scan_all_projects"] = bool(state.scan_all_projects)
                    payload["managed_projects"] = sorted(state.managed_projects)
                    payload["hub_project"] = hub
                    payload["hub_region"] = "asia-northeast3"
                    payload["service_name"] = "gcp-ai-usage-caps-api"
                    payload["org_id"] = getattr(state, "org_id", None)
                    payload["runtime_service_account"] = "ai-usage-caps-api@%s.iam.gserviceaccount.com" % hub
                    payload["enforcer_service_account"] = "ai-usage-caps-enforcer@%s.iam.gserviceaccount.com" % hub
                    payload["audit_project"] = hub
                    payload["audit_dataset"] = "ge_analytics"
                self._send(200, payload)
            elif path == "/v1/usage/users":
                start = q.get("start")
                end = q.get("end")
                lo = "%sT00:00:00Z" % start if start else None
                hi = None
                if end:
                    hi = (dt.date.fromisoformat(end) + dt.timedelta(days=1)).isoformat() + "T00:00:00Z"
                atoms = state.window_atoms(lo, hi, email=q.get("email"), surface=q.get("surface"))
                if q.get("project") and q.get("project") != "all":
                    atoms = [a for a in atoms if a.get("project") == q["project"]]
                rows = state.user_rows(atoms)
                chunk, more, cursor = _page(rows, query, 100, state.page_size)
                summary = {"active_users": len(rows),
                           "total_requests": sum(r["requests"] for r in rows),
                           "total_tokens": sum(r["total_tokens"] for r in rows),
                           "total_estimated_cost": round(sum(r["estimated_cost"] for r in rows), 6)}
                if not state.legacy_v1412:
                    summary["quota_breakdown"] = state.quota_breakdown(atoms)
                    loose = [a for a in atoms if not a["email"]]
                    summary["unattributed_requests"] = sum(a["requests"] for a in loose)
                    summary["unattributed_tokens"] = sum(a["total_tokens"] for a in loose)
                    summary["unattributed_estimated_cost"] = round(sum(state.cost(a) for a in loose), 6) if loose else None
                self._send(200, {"object": "list", "data": chunk, "has_more": more, "next_cursor": cursor,
                                 "total": len(chunk), "currency": state.currency,
                                 "range": {"start": start, "end": end, "granularity": "day",
                                           "timezone": state.timezone},
                                 "summary": summary,
                                 "telemetry": {"token_sources": dict(state.token_sources), "degraded_sources": []}})
            elif path.startswith("/v1/usage/users/") and len(path.split("/")) == 5:
                if not state.single_user_enabled:
                    self._error(404, "not_found", "Single-user usage endpoint not supported.")
                    return
                if state.legacy_reject_surface and q.get("surface"):
                    self._error(400, "bad_request", "Unknown query parameter: surface")
                    return
                email = path.split("/")[4].strip().lower()
                start = q.get("start")
                end = q.get("end")
                lo = "%sT00:00:00Z" % start if start else None
                hi = (dt.date.fromisoformat(end) + dt.timedelta(days=1)).isoformat() + "T00:00:00Z" if end else None
                atoms = state.window_atoms(lo, hi, email=email, surface=q.get("surface"))
                if q.get("project") and q.get("project") != "all":
                    atoms = [a for a in atoms if a.get("project") == q["project"]]
                rows = state.user_rows(atoms)
                urow = rows[0] if rows else {
                    "email": email, "uid": "caps-uid-not-acp", "principal_type": "user",
                    "by_model": [], "by_surface": {}, "by_project": [], "projects": [], "surfaces": [],
                    "last_active": None, "estimated_cost": 0.0, "cost_partial": False, "currency": state.currency,
                    "multi_project": False, **{k: 0 for k in COUNTERS},
                }
                if not state.legacy_v1412 and "quota_breakdown" not in urow:
                    urow["quota_breakdown"] = state.quota_breakdown(atoms)
                by_day = {}
                for a in atoms:
                    day = a["bucket_start"][:10]
                    rec = by_day.setdefault(day, {"date": day, "requests": 0, "total_tokens": 0})
                    rec["requests"] += a["requests"]
                    rec["total_tokens"] += a["total_tokens"]
                self._send(200, {
                    "object": "user_usage",
                    "range": {"start": start, "end": end, "granularity": q.get("granularity") or "day",
                              "timezone": state.timezone},
                    "user": urow,
                    "timeseries": [by_day[d] for d in sorted(by_day)],
                    "current_cap": state.single_cap_row(email),
                    "telemetry": {"token_sources": dict(state.token_sources), "degraded_sources": []},
                })
            elif path == "/v1/usage/facts":
                gran = q.get("granularity") or "day"
                group_by = [g for g in (q.get("group_by") or "user,surface,project,model").split(",") if g]
                atoms = state.window_atoms(q.get("start_time"), q.get("end_time"), email=q.get("email"),
                                           surface=q.get("surface"), model=q.get("model"))
                rows = state.facts(atoms, group_by, gran)
                chunk, more, cursor = _page(rows, query, 500, state.page_size)
                self._send(200, {"object": "list", "data": chunk, "has_more": more, "next_cursor": cursor,
                                 "total": len(chunk), "group_by": group_by, "currency": state.currency,
                                 "range": {"start_time": q.get("start_time"), "end_time": q.get("end_time"),
                                           "granularity": gran, "timezone": "UTC"},
                                 "telemetry": {"token_sources": dict(state.token_sources), "truncated": False}})
            elif path == "/v1/usage/models":
                rows = []
                for key in sorted({a["model"] for a in state.atoms}):
                    sub = [a for a in state.atoms if a["model"] == key]
                    rec = {k: sum(a[k] for a in sub) for k in COUNTERS}
                    rows.append(dict(rec, object="model_usage", model=key, estimated_cost=state.cost(rec),
                                     currency=state.currency, cost_partial=False))
                self._send(200, {"object": "list", "data": rows, "has_more": False, "next_cursor": None})
            elif path == "/v1/pricing":
                self._send(200, state.pricing)
            elif path == "/v1/caps/policy":
                self._send(200, state.policy_view())
            elif path == "/v1/cap-requests" and state.v191:
                rows = sorted(state.cap_requests.values(), key=lambda x: x["id"], reverse=True)
                counts = {k: sum(1 for x in rows if x["status"] == k)
                          for k in ("open", "approved", "rejected", "cancelled")}
                rows = [x for x in rows if q.get("status") in (None, x["status"]) and q.get("email") in (None, x["email"])]
                chunk, more, cursor = _page(rows, query, 100, state.page_size)
                self._send(200, {"object": "list", "data": chunk, "total": len(rows), "has_more": more,
                                 "next_cursor": cursor, "open_count": counts["open"],
                                 "summary": dict(counts, total=len(state.cap_requests))})
            elif path == "/v1/caps/protected-service-accounts" and state.v190:
                rows = state.protected_rows()
                chunk, more, cursor = _page(rows, query, 100, state.page_size)
                self._send(200, {"object": "list", "data": chunk, "has_more": more, "next_cursor": cursor,
                                 "total": len(rows)})
            elif path == "/v1/caps/users":
                rows = state.cap_rows()
                if q.get("email"):
                    rows = [r for r in rows if r["email"] == q["email"]]
                chunk, more, cursor = _page(rows, query, 100, state.page_size)
                self._send(200, {"object": "list", "data": chunk, "has_more": more, "next_cursor": cursor,
                                 "total": len(chunk), "period": {"start": state.window[0], "end": state.window[1]},
                                 "summary": {"total": len(rows)}})
            elif path.startswith("/v1/caps/users/") and len(path.split("/")) == 5:
                if not state.single_user_enabled:
                    self._error(404, "not_found", "Single-user cap endpoint not supported.")
                else:
                    email = path.split("/")[4].strip().lower()
                    self._send(200, state.single_cap_row(email))
            elif path.startswith("/v1/users/") and path.endswith("/projects") and len(path.split("/")) == 5:
                if not state.single_user_enabled:
                    self._error(404, "not_found", "User projects endpoint not supported.")
                elif state.legacy_reject_surface and q.get("project"):
                    self._error(400, "bad_request", "Unknown query parameter: project")
                else:
                    email = path.split("/")[3].strip().lower()
                    self._send(200, state.user_projects_view(email, start=q.get("start"), end=q.get("end"),
                                                             project=q.get("project")))
            elif path.startswith("/v1/users/") and path.endswith("/groups") and len(path.split("/")) == 5:
                if not state.groups_enabled or not state.single_user_enabled:
                    self._error(404, "not_found", "User groups endpoint not supported.")
                else:
                    email = path.split("/")[3].strip().lower()
                    self._send(200, state.user_groups_view(email))
            elif path == "/v1/audit-logs":
                items = list(reversed(state.audit))
                if q.get("action"):
                    items = [e for e in items if e.get("action") == q["action"]]
                if q.get("target"):
                    items = [e for e in items if e.get("target") == q["target"]]
                if q.get("actor"):
                    items = [e for e in items if e.get("actor") == q["actor"]]
                chunk, more, cursor = _page(items, query, 50, state.page_size)
                self._send(200, {"object": "list", "data": chunk, "has_more": more, "next_cursor": cursor})
            elif path == "/v1/billing/users":
                if state.legacy_v1412 and state.legacy_reject_surface and q.get("surface"):
                    self._error(400, "bad_request", "Unknown query parameter: surface")
                    return
                limit = int(q.get("limit") or 100)
                if limit > 500:
                    self._error(400, "bad_request", "limit must be at most 500")
                    return
                surf = q.get("surface")
                rows = state.billing_rows(q.get("month"), surface=surf, project=q.get("project"))
                chunk, more, cursor = _page(rows, query, 100, state.page_size)
                payload = {"object": "list", "month": q.get("month"), "currency": state.currency,
                           "allocation_mode": "credit_share", "complete": True, "data": chunk,
                           "has_more": more, "next_cursor": cursor, "total": len(rows), "by_project": [],
                           "totals": {}, "unattributed": []}
                if not state.legacy_v1412:
                    payload["surface"] = surf or "all"
                    atoms = [a for a in state.atoms if a["email"] and (not q.get("month") or a["bucket_start"][:7] == q.get("month"))]
                    if q.get("project") and q.get("project") != "all":
                        atoms = [a for a in atoms if a.get("project") == q.get("project")]
                    if surf and surf != "all":
                        atoms = [a for a in atoms if a["surface"] == surf]
                    payload["totals"] = {"quota_breakdown": state.quota_breakdown(atoms)}
                self._send(200, payload)
            elif path == "/v1/caps/projects":
                rows = [{"project_id": p, "in_workspace": True, "configured": rec,
                         "iam_deny_cap": {"amount": rec.get("monthly_usd"), "currency": "USD", "state": "CONFIGURED",
                                          "enforcement_status": "none"}, "cloud_billing_spend_cap": None,
                         **({"exempt_identities": list(state.exempt_identities.get(p, ())),
                             "unmetered_requests": state.unmetered_view(
                                 state.unmetered if p == "demo-project" else ())} if state.v190 else {})}
                        for p, rec in sorted(state.project_caps.items())]
                self._send(200, {"object": "list", "data": rows, "enforcement_mode": "log_iam_deny",
                                 "billing_account_configured": False, "billing_currency": None,
                                 "spend_caps_enabled": False, "sync_error": None, "total": len(rows)})
            elif path.startswith("/v1/projects/") and path.endswith("/vertex-logging"):
                parts = path.split("/")
                project = parts[3] if len(parts) >= 5 else ""
                if state.legacy_v1412:
                    self._error(404, "not_found", "Vertex logging endpoint not supported.")
                elif project not in state.managed_projects:
                    self._error(403, "forbidden", "Project '%s' is not managed by this control plane." % project)
                else:
                    rec = state.vertex_logging.get(project) or {
                        "object": "vertex_logging_status", "project": project,
                        "enabled": True, "state": "ENABLED", "readable": True,
                        "action": "none", "error": None, "note": "Request-response logging enabled",
                    }
                    self._send(200, rec)
            elif path.startswith("/v1/projects/") and path.endswith("/capabilities"):
                parts = path.split("/")
                project = parts[3] if len(parts) >= 5 else ""
                if project not in state.managed_projects:
                    self._error(403, "forbidden", "Project '%s' is not managed by this control plane." % project)
                else:
                    self._send(200, {
                        "object": "capabilities", "project_id": project,
                        "role": "hub" if project == state.hub_project else "managed",
                        "source": "cache",
                        "antigravity": {"available": True, "api_enabled": True, "locations": ["global", "us"],
                                        "inference_logs_recent": True, "reason": "dev_tools_enabled"},
                        "gemini_platform": {"available": True, "locations": ["global"]},
                        "gemini_enterprise": {"available": True, "locations": ["global"]},
                        "org_policy_writable": True, "quotas_api": True, "deny_writable": True,
                        "allowed_models_policy": None,
                    })
            elif path == "/v1/groups":
                if not state.groups_enabled:
                    self._error(404, "not_found", "Groups endpoint not supported.")
                else:
                    rows = state.ordered_groups()
                    if q.get("member"):
                        m = q["member"].strip().lower()
                        rows = [g for g in rows if m in g["effective_members"]]
                    chunk, more, cursor = _page(rows, query, 100, state.page_size)
                    self._send(200, {"object": "list", "data": chunk, "has_more": more, "next_cursor": cursor,
                                     "total": len(rows)})
            elif path == "/v1/groups/discover":
                if state.legacy_v1412 or not state.groups_enabled:
                    self._error(404, "not_found", "Group discovery not supported.")
                else:
                    raw_ci = list(getattr(state, "discovered_cloud_identity_groups", None) or [])
                    hub = sorted(state.managed_projects)[0] if state.managed_projects else "demo-project"
                    self._send(200, {
                        "object": "discovered_groups",
                        "total": len(raw_ci),
                        "service_account": "ai-usage-caps-api@%s.iam.gserviceaccount.com" % hub,
                        "customer_id": q.get("customer_id") or None,
                        "sources_checked": ["sa_membership"],
                        "errors": [],
                        "data": raw_ci,
                    })
            elif path.startswith("/v1/groups/") and len(path.split("/")) == 4:
                gid = path.split("/")[3]
                if not state.groups_enabled or gid not in state.groups:
                    self._error(404, "not_found", "Group not found.")
                else:
                    self._send(200, state.group_view(gid))
            elif path == "/v1/caps/groups":
                if not state.groups_enabled:
                    self._error(404, "not_found", "Group caps not supported.")
                else:
                    rows = state.group_cap_rows()
                    chunk, more, cursor = _page(rows, query, 100, state.page_size)
                    self._send(200, {"object": "list", "data": chunk, "has_more": more, "next_cursor": cursor,
                                     "total": len(rows), "period": {"start": state.window[0], "end": state.window[1]}})
            elif path.startswith("/v1/caps/groups/") and len(path.split("/")) == 5:
                gid = path.split("/")[4]
                if not state.groups_enabled or gid not in state.groups:
                    self._error(404, "not_found", "Group not found.")
                else:
                    hit = next(gc for gc in state.group_cap_rows() if gc["group"] == gid)
                    self._send(200, hit)
            else:
                self._error(404, "not_found", "Unknown path.")

        def _audit(self, action, target, details=None):
            state.audit.append({"id": "aud_%04d" % (len(state.audit) + 1), "timestamp": "2026-11-20T00:00:%02dZ"
                                % (len(state.audit) % 60), "action": action, "actor": "key:acp-bff",
                                "auth_type": "api_key", "target": target, "details": details or {}})

        def _decide(self, path, body):
            """POST /v1/cap-requests/{id}/approve | reject | cancel, with a replay for a known Idempotency-Key."""
            _, _, _, rid, action = path.split("/")
            key, rec = self.headers.get("Idempotency-Key"), state.cap_requests.get(rid)
            seen = state.idempotency.get(key) if key else None
            if seen is not None:
                if seen[:2] != (path, body):
                    return self._error(409, "conflict", "Idempotency-Key was used with another request.")
                return self._send(200, dict(seen[2], idempotent_replay=True))
            if rec is None:
                return self._error(404, "not_found", "Cap request not found.")
            if rec["status"] != "open":
                return self._error(409, "cap_request_already_decided", "The request is %s." % rec["status"])
            if action == "approve":
                approved = body.get("approved") or dict(rec["requested"])
                if any(v < (rec["current"].get(k) or 0) for k, v in approved.items()):
                    return self._error(400, "bad_request", "The approved amount is below the current cap.")
                if is_sa(rec["email"]) and body.get("confirm_service_account_impact") is not True:
                    return self._send(409, {"error": {
                        "type": "conflict", "code": "service_account_confirmation_required",
                        "message": "Confirm the impact.", "details": state.confirmation([rec["email"]])}})
                if (state.rules.get(rec["email"]) or {}).get("type") == "block":
                    return self._error(409, "user_block_rule_active", "User '%s' has an active block rule." % rec["email"])
                rec.update(approved=approved, duration=body.get("duration") or rec["duration"])
                state.rules[rec["email"]] = dict(approved, type="limit", note=body.get("note") or "")
                state.suspensions.pop(rec["email"], None)
            rec.update(status={"approve": "approved", "reject": "rejected", "cancel": "cancelled"}[action],
                       decided_at="2026-11-20T01:00:00Z", decided_by="key:acp-bff", note=body.get("note"))
            if key:
                state.idempotency[key] = (path, body, dict(rec))
            return self._send(200, rec)

        def _write(self, method):
            begun = self._begin(method)
            if begun is None:
                return
            path, _ = begun
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else None
            with state.lock:
                state.writes.append((method, path, dict(body) if isinstance(body, dict) else body))
            body = body if isinstance(body, dict) else {}
            parts = path.split("/")
            state.headers_seen.append((method, path, self.headers.get("Idempotency-Key")))
            if state.v191 and method == "POST" and path.startswith("/v1/cap-requests/") and len(parts) == 5:
                self._decide(path, body)
                return
            if state.v190:
                target = parts[4] if path.startswith("/v1/caps/users/") and method == "PUT" else (
                    parts[3] if path.startswith("/v1/users/") and path.endswith("/block") else None)
                confirmed = body.pop("confirm_service_account_impact", None) is True
                blocks = body.get("type") == "block" or body.get("on_limit") == "block" or path.endswith("/block")
                if target and is_sa(target) and not state.protected_reason(target):
                    if method == "PUT" and body.get("type", "limit") == "limit":
                        body.setdefault("on_limit", "notify")
                    if blocks and not confirmed:
                        self._send(409, {"error": {"type": "conflict", "code": "service_account_confirmation_required",
                                                   "message": "Confirm the impact.",
                                                   "details": state.confirmation([target])}})
                        return
                if target and state.protected_reason(target):
                    self._error(409, "protected_principal", "%s is a protected service account (%s)."
                                % (target, state.protected_reason(target)))
                    return
                if path.startswith("/v1/caps/protected-service-accounts/"):
                    self._protected_write(method, parts[4])
                    return
                if method == "POST" and path == "/v1/caps/policy/preview":
                    try:
                        self._send(200, state.preview(body))
                    except KeyError as err:
                        self._error(404, "not_found", "Group not found: %s" % err)
                    return
                if method == "PUT" and path == "/v1/caps/policy":
                    want = body.pop("if_policy_revision", None)
                    if want is not None and want != state.policy_revision():
                        self._error(409, "policy_revision_mismatch", "The policy changed since it was read.")
                        return
            if method == "PUT" and path == "/v1/caps/policy":
                if state.legacy_v1412 and ("exclude_included_quota" in body or "antigravity_included_quota_values" in body):
                    self._error(400, "bad_request", "Unknown field: exclude_included_quota")
                    return
                state.policy.update(body)
                if "currency" in body:
                    state.currency = body["currency"]
                self._audit("caps.policy.updated", "global", {"fields": sorted(body)})
                self._send(200, state.policy_view())
            elif path.startswith("/v1/caps/users/") and method in ("PUT", "DELETE"):
                email = parts[4]
                if method == "PUT":
                    rule = dict(body, email=email, type=body.get("type") or "limit", until=body.get("until"),
                                note=body.get("note") or "", updated_at="2026-11-20T00:00:00Z",
                                updated_by="key:acp-bff")
                    state.rules[email] = rule
                    self._audit("caps.user.updated", email, {"type": rule["type"]})
                    self._send(200, {"object": "user_cap_rule", "email": email, "rule": rule})
                elif email not in state.rules:
                    self._error(404, "not_found", "No individual spend cap rule found.")
                else:
                    state.rules.pop(email, None)
                    self._audit("caps.user.deleted", email)
                    self._send(200, {"email": email, "deleted": True})
            elif method == "POST" and path.startswith("/v1/users/") and path.endswith("/block"):
                email = parts[3]
                services = body.get("services") or list(state.policy["default_block_services"])
                state.blocks[email] = {"services": services, "until": body.get("until"),
                                       "reason": body.get("reason") or "", "source": "manual"}
                self._audit("user.blocked", email, {"until": body.get("until")})
                self._send(200, {"object": "user_block", "email": email, "status": "blocked",
                                 "blocked_services": services, "projects": None, "scope": "all",
                                 "reason": body.get("reason") or None, "until": body.get("until"),
                                 "enforcement": {"status": "applied"}})
            elif method == "POST" and path.startswith("/v1/users/") and path.endswith("/unblock"):
                email = parts[3]
                state.blocks.pop(email, None)
                state.suspensions.pop(email, None)
                if (state.rules.get(email) or {}).get("type") == "block":
                    state.rules.pop(email, None)
                self._audit("user.unblocked", email)
                self._send(200, {"object": "user_unblock", "email": email, "status": "active",
                                 "blocked_services": [], "remaining_group_blocks": [], "enforcement": {}})
            elif method == "POST" and path == "/v1/caps/enforce":
                state.enforce_bodies.append(body)
                dry = body.get("dryRun", True)    # the real API defaults to a dry run
                rows = state.cap_rows()
                auto = state.policy.get("enforcement_mode") == "auto"
                suspend = [r["email"] for r in rows if (state.held_by_policy(r) if state.v190
                                                        else r["status"] == "over_cap" and auto)]
                review = [r["email"] for r in rows if r["status"] == "over_cap" and not auto]
                restore = [r["email"] for r in rows if r["status"] == "suspended" and not r["over_cap"]]
                changes = []
                if not dry:
                    for email in suspend:
                        state.suspensions[email] = {"until": state.window[1]}
                        changes.append({"email": email, "action": "suspend", "status": "applied"})
                    for email in restore:
                        state.suspensions.pop(email, None)
                        changes.append({"email": email, "action": "restore", "status": "applied"})
                    self._audit("caps.enforce", "global", {"suspended": len(suspend)})
                self._send(200, {"object": "enforcement_run", "trigger": "api",
                                 "mode": "dry_run" if dry else "apply", "backend": state.policy[
                                     "enforcement_backend"], "enforcement_mode": state.policy["enforcement_mode"],
                                 "executed": not dry, "result": "dry_run" if dry else "success",
                                 "gates": [{"id": "G1_POLICY_READABLE", "status": "pass", "detail": "ok"}],
                                 "plan": {"suspend": suspend, "block": [], "restore": restore, "review": review,
                                          "deferred": [], "capacity_held": [], "withheld_restores": False,
                                          "aborted": False, "abort_reason": None, "change_budget": 10},
                                 "changes": changes})
            elif method == "POST" and path == "/v1/groups":
                if not state.groups_enabled:
                    self._error(404, "not_found", "Groups not supported.")
                else:
                    gid = str(body.get("id") or "").strip().lower()
                    if not gid:
                        self._error(400, "bad_request", "id required")
                    elif gid in state.groups:
                        self._error(409, "conflict", "Group already exists.")
                    else:
                        gg = body.get("google_group")
                        synced, sync_err, synced_at = [], None, None
                        if gg and gg in state.google_group_directory:
                            val = state.google_group_directory[gg]
                            if isinstance(val, list):
                                synced, synced_at = list(val), "2026-11-20T00:00:00Z"
                            else:
                                sync_err = str(val)
                        state.groups[gid] = {
                            "id": gid, "name": body.get("name") or gid, "description": body.get("description") or "",
                            "priority": int(body.get("priority", 100)), "members": list(body.get("members") or []),
                            "excluded": list(body.get("excluded") or []), "google_group": gg,
                            "synced_members": synced, "synced_at": synced_at, "sync_error": sync_err,
                        }
                        self._audit("group.created", gid, {"priority": state.groups[gid]["priority"]})
                        self._send(201, state.group_view(gid))
            elif path.startswith("/v1/groups/") and len(parts) == 4 and method in ("PATCH", "DELETE"):
                gid = parts[3]
                if not state.groups_enabled or gid not in state.groups:
                    self._error(404, "not_found", "Group not found.")
                elif method == "PATCH":
                    g = state.groups[gid]
                    for k in ("name", "description", "priority", "members", "excluded", "google_group"):
                        if k in body:
                            g[k] = body[k]
                    self._audit("group.updated", gid, {"priority": g.get("priority")})
                    resp = state.group_view(gid)
                    if not state.legacy_v1412:
                        resp["enforcement"] = {"executed": True, "applied": True, "suspended": [], "restored": []}
                    self._send(200, resp)
                else:
                    state.groups.pop(gid, None)
                    state.group_caps.pop(gid, None)
                    state.group_blocks.pop(gid, None)
                    self._audit("group.deleted", gid)
                    resp = {"id": gid, "deleted": True}
                    if not state.legacy_v1412:
                        resp["enforcement"] = {"executed": True, "applied": True, "suspended": [], "restored": []}
                    self._send(200, resp)
            elif path.startswith("/v1/groups/") and len(parts) == 5 and method == "POST":
                gid, sub = parts[3], parts[4]
                if not state.groups_enabled or gid not in state.groups:
                    self._error(404, "not_found", "Group not found.")
                elif sub == "members":
                    g = state.groups[gid]
                    cur = set(g.get("members") or ())
                    cur |= {m.lower() for m in (body.get("add") or ())}
                    cur -= {m.lower() for m in (body.get("remove") or ())}
                    g["members"] = sorted(cur)
                    self._audit("group.membership_changed", gid)
                    resp = state.group_view(gid)
                    if not state.legacy_v1412:
                        resp["enforcement"] = {"executed": True, "applied": True, "suspended": [], "restored": []}
                    self._send(200, resp)
                elif sub == "exclusions":
                    g = state.groups[gid]
                    cur = set(g.get("excluded") or ())
                    cur |= {m.lower() for m in (body.get("add") or ())}
                    cur -= {m.lower() for m in (body.get("remove") or ())}
                    g["excluded"] = sorted(cur)
                    resp = state.group_view(gid)
                    if not state.legacy_v1412:
                        resp["enforcement"] = {"executed": True, "applied": True, "suspended": [], "restored": []}
                    self._send(200, resp)
                elif sub == "sync":
                    g = state.groups[gid]
                    gg = g.get("google_group")
                    if not gg:
                        self._send(200, {"synced": False, "members": 0, "added": [], "removed": [],
                                         "error": "No google_group configured."})
                    else:
                        val = state.google_group_directory.get(gg)
                        if isinstance(val, list):
                            prev = set(g.get("synced_members") or ())
                            nxt = {m.lower() for m in val}
                            g["synced_members"] = sorted(nxt)
                            g["synced_at"] = "2026-11-20T01:00:00Z"
                            g["sync_error"] = None
                            self._send(200, {"synced": True, "members": len(nxt),
                                             "added": sorted(nxt - prev), "removed": sorted(prev - nxt)})
                        else:
                            err_msg = str(val or "Groups Reader role required.")
                            g["sync_error"] = err_msg
                            self._send(200, {"synced": False, "members": len(g.get("synced_members") or ()),
                                             "added": [], "removed": [], "error": err_msg,
                                             "hint": "Grant Groups Reader admin role in Google Workspace."})
                elif sub == "block":
                    g = state.group_view(gid)
                    state.group_blocks[gid] = {"services": body.get("services") or list(state.policy["default_block_services"]),
                                               "projects": body.get("projects"), "reason": body.get("reason") or "",
                                               "until": body.get("until")}
                    self._audit("group.blocked", gid)
                    self._send(200, {"object": "group_block", "group": gid,
                                     "members_blocked": list(g["effective_members"]), "members_not_affected": [],
                                     "enforcement": {"status": "applied"}})
                elif sub == "unblock":
                    state.group_blocks.pop(gid, None)
                    if (state.group_caps.get(gid) or {}).get("type") == "block":
                        state.group_caps.pop(gid, None)
                    self._audit("group.unblocked", gid)
                    still = [r["email"] for r in state.cap_rows() if r["email"] in state.groups[gid]["members"]
                             and r["status"] in ("blocked", "suspended")] if state.v190 else []
                    self._send(200, dict({"object": "group_unblock", "group": gid, "unblocked": True}, **({
                        "members_still_blocked": still, "still_blocked_checked": True, "still_blocked_details": [
                            {"email": e, "when": "now", "source": "user_block" if e in state.blocks else "user_limit",
                             "lift": "POST /v1/users/%s/unblock" % e} for e in still]} if state.v190 else {})))
                else:
                    self._error(404, "not_found", "Unknown group action.")
            elif path.startswith("/v1/caps/groups/") and len(parts) == 5 and method in ("PUT", "DELETE"):
                gid = parts[4]
                if not state.groups_enabled or gid not in state.groups:
                    self._error(404, "not_found", "Group not found.")
                elif method == "PUT":
                    if state.legacy_v1412 and "reconcile" in body:
                        self._error(400, "bad_request", "Unknown field: reconcile")
                        return
                    reconcile_flag = body.get("reconcile", True)
                    rule = {k: v for k, v in body.items() if k not in ("reconcile", "apply")}
                    rule["type"] = rule.get("type") or "limit"
                    rule["pool"] = rule.get("pool") or "per_member"
                    state.group_caps[gid] = rule
                    self._audit("caps.group.updated", gid, {"type": rule["type"], "pool": rule["pool"]})
                    resp = {"object": "group_cap_rule", "group": gid, "rule": rule}
                    if not state.legacy_v1412:
                        resp["enforcement"] = {"executed": bool(reconcile_flag), "applied": bool(reconcile_flag),
                                               "suspended": [], "restored": []}
                    self._send(200, resp)
                elif gid not in state.group_caps:
                    self._error(404, "not_found", "No group cap rule configured.")
                else:
                    state.group_caps.pop(gid, None)
                    self._audit("caps.group.deleted", gid)
                    resp = {"group": gid, "deleted": True}
                    if not state.legacy_v1412:
                        resp["enforcement"] = {"executed": True, "applied": True, "suspended": [], "restored": []}
                    self._send(200, resp)
            elif path.startswith("/v1/caps/projects/") and path.endswith("/lift") and method == "POST":
                project = parts[4]
                if project not in state.project_caps:
                    self._error(404, "not_found", "No project cap configured.")
                else:
                    self._send(200, {"object": "project_cap_lift", "project_id": project, "status": "lifted",
                                     "message": "Lifted until next month."})
            elif path.startswith("/v1/caps/projects/") and method in ("PUT", "DELETE"):
                project = parts[4]
                if method == "PUT":
                    # Mirror real spend_caps.py:954-965 strict currency/amount validation.
                    raw_cur = body.get("currency")
                    if raw_cur is None:
                        ccy, field_name = "USD", "monthly_usd"
                        raw_amt = body.get("monthly_usd", body.get("amount"))
                    else:
                        ccy = str(raw_cur).strip().upper() if isinstance(raw_cur, str) else ""
                        if len(ccy) != 3 or not ccy.isalpha():
                            self._error(400, "bad_request", "Field 'currency' must be an ISO 4217 code such as USD or KRW.")
                            return
                        field_name = "amount"
                        raw_amt = body.get("amount", body.get("monthly_usd") if ccy == "USD" else None)
                    if isinstance(raw_amt, bool) or not isinstance(raw_amt, (int, float)) or not (0 <= raw_amt <= 1e9):
                        self._error(400, "bad_request", "Field '%s' must be a number between 0 and 1e9." % field_name)
                        return
                    amount = float(raw_amt)
                    prev = state.project_caps.get(project) or {}
                    if state.legacy_v1412:
                        # Legacy Caps API v1.4.12 resets services/exceptions when omitted from PUT body!
                        svcs = list(body["services"]) if body.get("services") is not None else [
                            "antigravity", "gemini_platform", "gemini_enterprise"
                        ]
                        excs = list(body["exceptions"]) if body.get("exceptions") is not None else []
                    else:
                        svcs = list(body["services"]) if body.get("services") is not None else list(
                            prev.get("services") or ["antigravity", "gemini_platform", "gemini_enterprise"]
                        )
                        excs = list(body["exceptions"]) if body.get("exceptions") is not None else list(
                            prev.get("exceptions") or []
                        )
                    state.project_caps[project] = {
                        "project_id": project,
                        "monthly_usd": amount if ccy == "USD" else None,
                        "amount": amount,
                        "currency": ccy,
                        "action": body.get("action") or "hard_cap",
                        "services": svcs,
                        "exceptions": excs,
                    }
                    if state.v190:
                        state.project_caps[project]["service_accounts"] = body.get("service_accounts") or "block"
                    self._send(200, {"object": "project_cap", "project_id": project, "dry_run": bool(
                        body.get("dryRun")), "configured": state.project_caps[project],
                        "apply_result": {"status": "dry_run" if body.get("dryRun") else "configured"}
                        if body.get("apply", True) else None})
                elif project not in state.project_caps:
                    self._error(404, "not_found", "No project cap configured.")
                else:
                    state.project_caps.pop(project, None)
                    self._send(200, {"object": "project_cap_deleted", "project_id": project, "deleted": True})
            elif method == "POST" and path.startswith("/v1/projects/") and path.endswith("/vertex-logging/enable"):
                parts = path.split("/")
                project = parts[3] if len(parts) >= 5 else ""
                if project not in state.managed_projects:
                    self._error(404, "not_found", "Project '%s' is not a managed project of this hub." % project)
                else:
                    rec = {
                        "object": "vertex_inference_logging", "project": project,
                        "enabled": True, "state": "ENABLED", "readable": True,
                        "action": "enabled", "error": None,
                    }
                    state.vertex_logging[project] = rec
                    self._send(200, rec)
            else:
                self._error(404, "not_found", "Unknown path.")

        def _protected_write(self, method, email):
            if not state.protected_scope_ok:
                self._error(403, "forbidden", "The key lacks the scope users:write.")
            elif method == "PUT":
                if email not in state.builtin_protected():
                    state.protected.setdefault(email, {"note": "", "updated_at": "2026-11-20T00:00:00Z",
                                                       "updated_by": "key:acp-bff"})
                self._send(200, {"object": "protected_service_account", "email": email, "protected": True})
            elif email in state.builtin_protected():
                self._error(409, "builtin_protected", "Built-in entries cannot be removed.")
            elif email not in state.protected:
                self._error(404, "not_found", "Not registered.")
            else:
                state.protected.pop(email)
                self._send(200, {"email": email, "deleted": True})

        def do_PUT(self):  # noqa: N802
            self._write("PUT")

        def do_POST(self):  # noqa: N802
            self._write("POST")

        def do_PATCH(self):  # noqa: N802
            self._write("PATCH")

        def do_DELETE(self):  # noqa: N802
            self._write("DELETE")

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            # Timeout tests disconnect before the answer is written: a broken pipe is expected there.
            return

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state, "http://127.0.0.1:%d" % server.server_address[1]
