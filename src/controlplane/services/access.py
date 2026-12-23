"""Account access for Google sign-in (administrators only): approved accounts, roles and pending
access requests.

Approved accounts are security.admins (role admin) and security.allowed_users (role viewer), each
an exact email or a *@domain pattern. Entries from config.yaml or the environment ("config") are
fixed; entries added here ("ui") are stored as settings overrides. Removing an account also revokes
its existing sessions.

When Google sign-in goes through Identity-Aware Proxy (the sign-in bridge, or a dashboard behind IAP),
approving a Google account also admits it at IAP, and the summary shows who IAP admits (iap_access).
"""

from __future__ import annotations

import logging
import re
import time

from .. import config
from ..auth import check_password_policy, hash_password
from ..httpkit import ApiError, now_iso
from ..security import admin_guard, is_admin_email, uid_for
from ..settings_store import ACCOUNT_ID_RE
from . import iap_access, oauth_client

LOG = logging.getLogger("controlplane.access")

ROLES = ("admin", "viewer")


def _norm_member(value, allow_wildcard=False, allow_account_id=False):
    if not isinstance(value, str) or len(value) > 254:
        raise ApiError("bad_request", "Field 'email' must be an email address or a *@domain pattern.")
    member = value.strip().lower()
    if allow_wildcard and member in ("*", "*@*"):
        return "*"
    if config.EMAIL_RE.match(member) or config.ADMIN_PATTERN_RE.match(member):
        return member
    if allow_account_id and ACCOUNT_ID_RE.match(member):
        return member
    raise ApiError("bad_request", "Field 'email' must be an email address or a *@domain pattern.")


def _norm_members(body, allow_wildcard=False, allow_account_id=False, existing_accounts=()):
    """Accepts either a single email/pattern/ID, a comma/newline/whitespace-separated string in 'email',
    or a list in 'emails'. Returns a deduplicated list of validated members."""
    raw_list = body.get("emails")
    if isinstance(raw_list, list):
        tokens = [str(x).strip() for x in raw_list if str(x).strip()]
    else:
        raw = body.get("email")
        if not isinstance(raw, str) or not raw.strip():
            raise ApiError("bad_request", "Field 'email' must be an email address or a *@domain pattern.")
        tokens = [t.strip() for t in re.split(r"[,;\s]+", raw) if t.strip()]
    if not tokens or len(tokens) > 200:
        raise ApiError("bad_request", "Provide between 1 and 200 email addresses or *@domain patterns.")
    out = []
    seen = set()
    existing = set(existing_accounts or ())
    for token in tokens:
        t_low = token.lower()
        can_id = allow_account_id or t_low == "admin" or t_low in existing
        member = _norm_member(token, allow_wildcard=allow_wildcard, allow_account_id=can_id)
        if member not in seen:
            seen.add(member)
            out.append(member)
    return out


def _ui_lists(mgr):
    sec = mgr.overrides().get("security") or {}
    return list(sec.get("admins") or []), list(sec.get("allowed_users") or [])


def _approved(email, sec):
    return is_admin_email(email, sec.get("admins")) or is_admin_email(email, sec.get("allowed_users"))


def _initial_password_source(ctx):
    """'default' while the built-in admin still uses the bootstrap password 'admin', 'secret' while it uses a
    deployment-provided initial password (Secret Manager), None once a custom password is stored (or no auth)."""
    auth = getattr(ctx.app, "auth", None)
    if auth is None or not auth.default_admin_password_active():
        return None
    initial = str(auth.initial_admin_password() or "")
    from ..auth import DEFAULT_INITIAL_ADMIN_PASSWORD
    return "default" if initial.strip().lower() == DEFAULT_INITIAL_ADMIN_PASSWORD else "secret"


def summary(ctx):
    mgr = ctx.app.settings
    effective, _ = mgr.snapshot()
    sec = effective["security"]
    base = mgr.base["security"]
    base_admins = list(base.get("admins") or [])
    base_allowed = list(base.get("allowed_users") or [])
    actor = ctx.identity.email
    state = mgr.auth_state()
    last = state.get("lastLogin") or {}
    accounts = state.get("accounts") or {}
    users = []
    seen = set()

    # 1. Built-in default administrator account ('admin')
    admin_meta = accounts.get("admin") or {}
    seen.add("admin")
    users.append({
        "email": "admin",
        "role": "admin",
        "source": "builtin",
        "pattern": False,
        "hasPassword": True,
        "defaultPassword": bool(getattr(ctx.app, "auth", None) is not None and
                                ctx.app.auth.default_admin_password_active()),
        # Where the initial password in use comes from (QA WS4-09): "default" = the bootstrap password 'admin',
        # "secret" = a deployment secret (Secret Manager, ADMIN_INITIAL_PASSWORD); None once a custom password is set.
        "initialPasswordSource": _initial_password_source(ctx),
        "lastLogin": last.get("admin"),
        "self": actor == "admin",
        "canRemove": False,
        "canChangeRole": False,
    })

    def add(member, role, base_list):
        if member in seen:
            return
        seen.add(member)
        in_config = member in base_admins or member in base_allowed
        is_pattern = member == "*" or member.startswith("*@")
        acct_meta = accounts.get(member) or {}
        users.append({"email": member, "role": role, "source": "config" if member in base_list else "ui",
                      "pattern": is_pattern, "hasPassword": bool(acct_meta.get("passwordHash")),
                      "defaultPassword": False, "lastLogin": last.get(member),
                      "self": member == actor,
                      "canRemove": not in_config and member != actor,
                      "canChangeRole": member != actor and member not in base_admins and member != "*"})

    for member in sec.get("admins") or []:
        add(member, "admin", base_admins)
    for member in sec.get("allowed_users") or []:
        add(member, "viewer", base_allowed)

    # 2. Additional ID/Password accounts stored in auth["accounts"]
    for acct_id, meta in accounts.items():
        if acct_id in seen:
            continue
        seen.add(acct_id)
        role = "admin" if meta.get("role") == "admin" else "viewer"
        users.append({
            "email": acct_id,
            "role": role,
            "source": "ui",
            "pattern": False,
            "hasPassword": bool(meta.get("passwordHash")),
            "defaultPassword": False,
            "lastLogin": last.get(acct_id),
            "self": acct_id == actor,
            "canRemove": acct_id != actor,
            "canChangeRole": acct_id != actor,
        })

    users.sort(key=lambda u: (u["email"] != "admin", u["role"] != "admin", u["pattern"], u["email"]))
    requests = [r for r in reversed(state.get("requests") or []) if not _approved(r["email"], sec)]
    refresh = str((getattr(ctx, "params", None) or {}).get("refresh") or "") == "1"
    google = iap_access.status(ctx.app, ctx.quota_project, refresh=refresh)
    if google.get("enabled"):
        approved = set(sec.get("admins") or []) | set(sec.get("allowed_users") or [])
        for user in users:
            if user["email"] not in approved:
                continue
            user["iap"] = iap_access.coverage(google, user["email"])
            last = iap_access.last_result(user["email"])
            if last and user["iap"] != "covered":
                user["iapLast"] = last
    return {"authMode": ctx.identity.auth_mode, "users": users, "requests": requests,
            "sessionHours": sec.get("session_hours"), "self": actor, "google": google,
            "oauth": oauth_client.summary(ctx.app, oauth_client.redirect_uri(ctx.app))}


def _save_lists(ctx, admins, allowed):
    ctx.app.settings.update_section("security", {"admins": admins, "allowed_users": allowed}, ctx.identity.email,
                                    check=admin_guard(ctx.identity))
    ctx.app.on_settings_changed()


def _grant_iap(ctx, entries):
    """Admits approved Google entries at IAP. Never fails the approval itself: the outcome is returned to the
    administrator (iapResults) and shown next to the account."""
    try:
        return iap_access.grant(ctx.app, ctx.quota_project, entries)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("IAP sign-in access not updated reason=%s", type(err).__name__)
        return [{"entry": e, "principal": iap_access.principal_for(e), "result": "failed", "at": now_iso()}
                for e in entries if iap_access.principal_for(e)]


def _drop_requests(ctx, members):
    wildcard = "*" in members
    exact = {m for m in members if m != "*" and not m.startswith("*@")}
    domains = {m[2:] for m in members if m.startswith("*@")}
    if not wildcard and not exact and not domains:
        return

    def apply(auth):
        if wildcard:
            auth["requests"] = []
            return
        kept = []
        for r in auth["requests"]:
            em = (r.get("email") or "").strip().lower()
            dom = em.rpartition("@")[2] if "@" in em else ""
            if em in exact or (dom and dom in domains):
                continue
            kept.append(r)
        auth["requests"] = kept
    ctx.app.settings.mutate_auth(apply, ctx.identity.email)


def save_user(ctx, handler=None):
    """POST /api/v1/access/users {email|emails, role, password?}: approve accounts, create ID/Password accounts,
    change roles, or update passwords."""
    role = ctx.body.get("role")
    if role not in ROLES:
        raise ApiError("bad_request", "Field 'role' must be 'admin' or 'viewer'.")
    raw_password = ctx.body.get("password")
    if raw_password is not None and raw_password != "":
        if not isinstance(raw_password, str):
            raise ApiError("bad_request", "Field 'password' must be a string.")
        has_password = True
        check_password_policy(raw_password)
    else:
        has_password = False
    existing_accounts = (ctx.app.settings.auth_state() or {}).get("accounts") or {}
    members = _norm_members(ctx.body, allow_wildcard=(role == "viewer" and not has_password),
                            allow_account_id=has_password, existing_accounts=existing_accounts.keys())
    base = ctx.app.settings.base["security"]
    base_admins = list(base.get("admins") or [])
    base_allowed = list(base.get("allowed_users") or [])
    for member in members:
        if member == "admin" and role != "admin":
            raise ApiError("conflict", "The built-in 'admin' account must remain an administrator.")
        if member == "admin" and has_password and raw_password.strip().lower() == "admin":
            raise ApiError("bad_request", "Administrator password cannot be 'admin'.")
        if member == ctx.identity.email and role != "admin":
            raise ApiError("conflict", "You cannot remove your own administrator role.")
        if role == "viewer" and member in base_admins:
            raise ApiError("conflict", "This administrator is defined in the deployment configuration and cannot be "
                                       "changed here.")
        if has_password and (member == "*" or member.startswith("*@")):
            raise ApiError("bad_request", "Passwords can only be set on individual accounts, not domain wildcards.")
        if has_password:
            # Same policy as the self-service change (8+ characters, not the account ID).
            check_password_policy(raw_password, member)

    email_members = [m for m in members if m == "*" or "@" in m]
    if email_members:
        admins, allowed = _ui_lists(ctx.app.settings)
        member_set = set(email_members)
        admins = [m for m in admins if m not in member_set]
        allowed = [m for m in allowed if m not in member_set]
        for member in email_members:
            if role == "admin" and member not in base_admins:
                admins.append(member)
            elif role == "viewer" and member not in base_allowed:
                allowed.append(member)
        _save_lists(ctx, admins, allowed)
        _drop_requests(ctx, email_members)
    iap_results = _grant_iap(ctx, email_members) if email_members else []

    id_or_pw_members = [m for m in members if has_password or "@" not in m or m in existing_accounts]
    explicit_members = [m for m in members if m != "*" and not m.startswith("*@")]
    caller_email = str(getattr(ctx.identity, "email", "") or "").strip().lower()
    rotated_self_ims = {"value": 0}
    sign_in = getattr(ctx.app, "auth", None)
    retire_initial_admin = bool(has_password and "admin" in id_or_pw_members and sign_in is not None and
                                sign_in.default_admin_password_active())
    pw_hashes = {m: hash_password(raw_password) for m in id_or_pw_members
                 if has_password and m != "*" and not m.startswith("*@")}
    if id_or_pw_members or explicit_members:
        when = now_iso()

        def apply_accounts(auth):
            blocked = auth.get("blocked") or {}
            for member in explicit_members:
                blocked.pop(member, None)
            accts = auth.setdefault("accounts", {})
            revoked = auth.setdefault("revoked", {})
            now_ms = int(time.time() * 1000)
            for member in id_or_pw_members:
                if member == "*" or member.startswith("*@"):
                    continue
                cur = dict(accts.get(member) or {})
                cur["role"] = "admin" if member == "admin" else role
                member_hash = pw_hashes.get(member)
                if member_hash:
                    cur["passwordHash"] = member_hash
                    prev_rev = int(revoked.get(member, 0))
                    if member == caller_email:
                        new_ims = max(now_ms + 1, prev_rev + 2)
                        revoked[member] = new_ims - 1
                        rotated_self_ims["value"] = new_ims
                    else:
                        revoked[member] = max(now_ms, prev_rev + 1)
                cur["updatedAt"] = when
                accts[member] = cur
        ctx.app.settings.mutate_auth(apply_accounts, ctx.identity.email)
        if retire_initial_admin:
            from . import system
            system._retire_initial_admin_secret(ctx)

    for member in members:
        LOG.info("access granted member=%s role=%s pw=%s", uid_for(member), role, has_password)
    out = summary(ctx)
    out["iapResults"] = iap_results
    if rotated_self_ims["value"] and handler is not None and getattr(ctx.app, "auth", None) is not None:
        cookie = ctx.app.auth.issue_rotated_session_cookie(
            ctx.identity, handler.headers, ctx.settings, rotated_self_ims["value"]
        )
        return out, [("Set-Cookie", cookie)]
    return out


def delete_user(ctx):
    """POST /api/v1/access/users/delete {email}: remove an account and revoke its sessions."""
    existing_accounts = (ctx.app.settings.auth_state() or {}).get("accounts") or {}
    raw_email = str(ctx.body.get("email") or "").strip().lower()
    if raw_email == "admin":
        raise ApiError("conflict", "The built-in 'admin' account cannot be deleted. You can change its password instead.")
    member = _norm_member(ctx.body.get("email"), allow_wildcard=True,
                          allow_account_id=(raw_email in existing_accounts))
    if member == ctx.identity.email:
        raise ApiError("conflict", "You cannot remove your own access.")
    base = ctx.app.settings.base["security"]
    if member in (base.get("admins") or []) or member in (base.get("allowed_users") or []):
        raise ApiError("conflict", "This account is defined in the deployment configuration (config.yaml or "
                                   "environment) and cannot be removed here.")
    admins, allowed = _ui_lists(ctx.app.settings)
    in_lists = member in admins or member in allowed
    in_accounts = member in existing_accounts
    if not in_lists and not in_accounts:
        raise ApiError("not_found", "Account not found.")
    if in_lists:
        _save_lists(ctx, [m for m in admins if m != member], [m for m in allowed if m != member])
    if member != "*" and not member.startswith("*@"):
        epoch = int(time.time() * 1000)

        def apply(auth):
            auth.get("accounts", {}).pop(member, None)
            auth["revoked"][member] = epoch
        ctx.app.settings.mutate_auth(apply, ctx.identity.email)
        if in_lists and "@" in member:
            try:
                iap_access.revoke(ctx.app, ctx.quota_project, [member])
            except Exception as err:  # pylint: disable=broad-except
                LOG.warning("IAP sign-in access not removed reason=%s", type(err).__name__)
    LOG.info("access removed member=%s", uid_for(member))
    return summary(ctx)


def dismiss_request(ctx):
    """POST /api/v1/access/requests/dismiss {email}."""
    member = _norm_member(ctx.body.get("email"))
    _drop_requests(ctx, [member])
    return summary(ctx)


def _refreshed_summary(ctx, results):
    ctx.params = dict(getattr(ctx, "params", None) or {}, refresh="1")
    out = summary(ctx)
    out["iapResults"] = results
    return out


def sync_iap(ctx):
    """POST /api/v1/access/iap/sync: admits every approved Google account and *@domain rule at IAP (adds only what
    is missing) and returns the refreshed summary with one result per entry."""
    effective, _ = ctx.app.settings.snapshot()
    sec = effective["security"]
    if iap_access.resource(ctx.app) is None:
        raise ApiError("conflict", "Google sign-in on this deployment does not go through Identity-Aware Proxy.")
    entries = list(sec.get("admins") or []) + list(sec.get("allowed_users") or [])
    return _refreshed_summary(ctx, _grant_iap(ctx, entries))


_BARE_DOMAIN_RE = re.compile(r"^@?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\Z")


def allow_iap(ctx):
    """POST /api/v1/access/iap {member}: lets a domain (example.com or *@example.com) or one Google account sign in
    through IAP without approving it. Accounts that are not approved then reach the dashboard and appear as access
    requests, so administrators approve people as they ask."""
    raw = str(ctx.body.get("member") or "").strip().lower()
    bare = _BARE_DOMAIN_RE.match(raw)
    entry = "*@" + bare.group(1) if bare else raw
    if len(entry) > 254 or iap_access.principal_for(entry) is None:
        raise ApiError("bad_request", "Field 'member' must be a domain (example.com), a *@domain pattern or an email "
                                      "address.")
    if iap_access.resource(ctx.app) is None:
        raise ApiError("conflict", "Google sign-in on this deployment does not go through Identity-Aware Proxy.")
    results = _grant_iap(ctx, [entry])
    LOG.info("IAP sign-in access requested kind=%s result=%s", "domain" if entry.startswith("*@") else "user",
             results[0]["result"] if results else "none")
    return _refreshed_summary(ctx, results)


def connect_oauth(ctx, handler):
    """POST /api/v1/access/oauth {clientId, clientSecret}: connects a Google OAuth client of this project so every
    approved Google account can sign in, including accounts outside the organization. Google checks the client and the
    redirect URI first; the secret goes to Secret Manager. No redeployment."""
    redirect = oauth_client.redirect_uri(ctx.app, handler.headers)
    if not redirect:
        raise ApiError("bad_request", "The dashboard address is unknown. Set PUBLIC_BASE_URL and deploy again.")
    oauth_client.connect(ctx.app, ctx.quota_project, ctx.identity.email, ctx.body.get("clientId"),
                         ctx.body.get("clientSecret"), redirect)
    return summary(ctx)


def disconnect_oauth(ctx):
    """POST /api/v1/access/oauth/delete: stops using the connected OAuth client (back to the IAP sign-in bridge, or
    ID/password sign-in only when there is no bridge)."""
    oauth_client.disconnect(ctx.app, ctx.quota_project, ctx.identity.email)
    return summary(ctx)
