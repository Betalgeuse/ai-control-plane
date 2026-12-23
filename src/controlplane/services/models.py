"""Models and tokens: per-model usage from billing, Cloud Monitoring and Antigravity."""

from __future__ import annotations

import datetime as dt
import logging
import math
import re

from .. import caps_client, config, identity, timeutil
from ..cache import TTLCache
from ..gcp import GcpError
from ..httpkit import ApiError
from ..security import uid_for
from . import base as _base
from .base import (bucket_sql, money, range_params, ratio, to_float, to_int)
from .billing import ai_clause, billing_fields, excluded_clause, is_excluded
from . import caps_usage
from . import monitoring

LOG = logging.getLogger("controlplane.models")

QUALIFIER_RE = re.compile(r"(?i)(?:<=|>=|=<|=>|<|>|\u2264|\u2265|up to|over|above|below)\s*\d+(?:\.\d+)?\s*[km]\b"
                          r"(?:\s*(?:input\s+)?tokens?)?")
FOOTNOTE_RE = re.compile(
    r"(?i)(?:\*+.*|[\u00b9\u00b2\u00b3\u2070-\u2079]+.*"
    r"|(?:\b|(?<=[a-z0-9]))(?:through|starting|effective)\s+"
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
    r"sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b.*"
    r"|\bwhen\s+.*)"
)
WORD_SPLIT_RE = re.compile(r"[\s_\-\u2013\u2014,:;/|\[\]{}]+")
PAREN_RE = re.compile(r"\(([^)]*)\)")
DIGIT_RE = re.compile(r"\d")
# Families that anchor a model name inside free-text billing SKU descriptions. Partner models of other
# families are still recognized through their billing service name (see parse_sku). No versions are listed.
FAMILIES = {"gemini", "gemma", "medgemma", "paligemma", "codegemma", "shieldgemma", "medlm",
            "claude", "llama", "mistral", "mixtral", "codestral", "ministral", "pixtral",
            "imagen", "veo", "chirp", "lyria", "jamba", "deepseek", "qwen", "gpt", "grok",
            "command", "glm", "minimax", "kimi", "nova", "embedding"}
# Media and speech model families billed per second, clip, image or minute rather than per token.
NON_TOKEN_FAMILIES = frozenset({"imagen", "veo", "chirp", "lyria"})
# Words that can directly follow the family word as the start of a model name (besides a version).
TIERS = {"pro", "flash", "lite", "ultra", "nano", "omni", "sonnet", "opus", "haiku", "instant", "large", "medium",
         "small", "fast", "mini", "oss", "live", "embedding", "native", "image", "tts", "hd", "clip", "coder",
         "maverick", "scout", "max", "plus", "turbo", "air", "vision", "reasoning"}
# Words that end a model name: modality, measure, pricing dimension or connector.
STOP_WORDS = {"text", "input", "output", "caching", "cached", "cache", "token", "tokens", "count", "predictions",
              "prediction", "generation", "generations", "characters", "character", "seconds", "second", "requests",
              "request", "read", "write", "ttl", "context", "window", "size", "from", "to", "video", "audio", "music",
              "search", "query", "queries", "grounding", "with", "for", "and", "per", "in", "on", "of", "by",
              "images", "storage", "training", "tuning", "endpoint", "hour", "hours", "node", "usage", "calls", "call"}
# Qualifiers skipped inside a model name: location, release stage, pricing tier and context band.
SKIP_WORDS = {"global", "regional", "ga", "preview", "short", "long", "thinking", "priority", "flex", "standard",
              "batch", "online", "free", "latest", "exp", "experimental"}
MODALITIES = {"text", "image", "audio", "video"}
# Words before the model name that describe the API call or the vendor rather than a product.
GENERIC_WORDS = {"generate", "content", "generatecontent", "bidi", "batch", "online", "predict", "prediction",
                 "predictions", "token", "tokens", "count", "input", "output", "cached", "cache", "caching", "text",
                 "image", "audio", "video", "for", "the", "search", "query", "grounding", "request", "requests",
                 "live", "streaming", "stream", "api", "model", "models", "vertex", "ai", "garden", "a", "an",
                 "cloud", "tts", "speech",
                 "anthropic", "google", "meta", "openai", "ai21", "labs", "nvidia", "xai", "cohere", "alibaba",
                 "zhipu", "moonshot", "partner", "maas"}
ACRONYMS = {"tts": "TTS", "hd": "HD", "gpt": "GPT", "oss": "OSS", "ai": "AI", "api": "API", "glm": "GLM"}
VENDORS = {"gemini": "Google", "gemma": "Google", "medgemma": "Google", "paligemma": "Google",
           "codegemma": "Google", "shieldgemma": "Google", "medlm": "Google",
           "imagen": "Google", "veo": "Google", "chirp": "Google", "lyria": "Google", "google": "Google",
           "claude": "Anthropic", "anthropic": "Anthropic",
           "llama": "Meta", "meta": "Meta",
           "mistral": "Mistral AI", "mixtral": "Mistral AI", "codestral": "Mistral AI",
           "ministral": "Mistral AI", "pixtral": "Mistral AI",
           "grok": "xAI", "xai": "xAI",
           "deepseek": "DeepSeek",
           "qwen": "Alibaba Cloud",
           "gpt": "OpenAI", "openai": "OpenAI",
           "command": "Cohere", "cohere": "Cohere",
           "glm": "Zhipu AI",
           "minimax": "MiniMax",
           "kimi": "Moonshot AI"}
OTHER_MEASURES = ("images", "seconds", "characters", "requests", "other")
# One SKU billed for several model versions, for example "Gemini 3.0 Pro / 3.1 Pro / 3 Pro Image - Text Input": the
# family word, the first model, then " / " and further versions up to the " - " that starts the measure.
MULTI_MODEL_RE = re.compile(r"(?i)\b((?:%s)\s+[^/\-\u2013\u2014]*?\d[^/\-\u2013\u2014]*?)\s+/\s+(\d[^\-\u2013\u2014]*?)"
                            r"(?=\s+[-\u2013\u2014]\s+|\s*$)" % "|".join(sorted(FAMILIES)))
NEW_MODEL_DAYS = 7


def _model_words(low, i, for_form):
    """Model name words starting at the family word low[i], or None when the family word is only a brand
    prefix (for example "Gemini Enterprise" or "Gemini API")."""
    j = i + 1
    if j >= len(low) or not (DIGIT_RE.search(low[j]) or low[j] in TIERS):
        return None
    out = [low[i]]
    if low[i] == "embedding" and i > 0 and low[i - 1] in ("text", "multimodal"):
        out.insert(0, low[i - 1])
    while j < len(low):
        word = low[j]
        nxt = j + 1
        while nxt < len(low) and low[nxt] in SKIP_WORDS:
            nxt += 1
        following = low[nxt] if nxt < len(low) else None
        if word in SKIP_WORDS:
            j += 1
            continue
        if word == "native" and following in ("image", "audio"):
            out.extend([word, following])
            j = nxt + 1
            continue
        if word == "image":
            # "Flash Image Image Output": the first "image" names the model. In the call form
            # "... token count for Gemini 3 Pro Image" the full model name comes last. For Gemini SKUs
            # ("Gemini 2.5 Flash Image Output - Predictions" or standalone "Gemini 3.1 Flash Image"),
            # "image" before output/generation or at the end of a standalone title also names the model.
            if "image" not in out and (
                    following in MODALITIES
                    or (for_form and (following is None or following in STOP_WORDS))
                    or (low[i] == "gemini" and (following in ("output", "generation", "generations")
                                                or (i == 0 and following is None)))):
                out.append(word)
                j += 1
                continue
            break
        if word in STOP_WORDS:
            break
        out.append(word)
        j += 1
    return out


def _paren_model(text, brand_family):
    """Model named in parentheses, for example "(Flash 3.5)" after a "Gemini Enterprise" product prefix."""
    low = [w.lower().strip(".") for w in WORD_SPLIT_RE.split(text or "") if w.strip(".")]
    for i, word in enumerate(low):
        if word in FAMILIES:
            words = _model_words(low, i, False)
            if words:
                return words
    if brand_family and any(DIGIT_RE.search(w) for w in low) and any(w in TIERS for w in low):
        versions = [w for w in low if DIGIT_RE.search(w)]
        rest = [w for w in low if not DIGIT_RE.search(w) and w not in SKIP_WORDS and w not in STOP_WORDS]
        return [brand_family] + versions + rest
    return None


def _is_model_service(service):
    """Partner models are billed under their own service name, for example "Claude Sonnet 4.5"."""
    words = [w for w in WORD_SPLIT_RE.split(service or "") if w]
    return bool(words) and any(DIGIT_RE.search(w) for w in words) and any(w.isalpha() for w in words)


def _first_alternative(text):
    """Keeps the first model of a multi-model SKU ("Gemini 3.0 Pro / 3.1 Pro / 3 Pro Image - Text Input" -> "Gemini
    3.0 Pro - Text Input"), so the versions are not joined into one made-up model key. A first model without a tier
    word takes the tier of the next version ("Gemini 3 / 3.1 Pro - ..." -> "Gemini 3 Pro - ...")."""
    hit = MULTI_MODEL_RE.search(text or "")
    if not hit:
        return text
    first = hit.group(1).strip()
    if not any(w.lower() in TIERS for w in WORD_SPLIT_RE.split(first)[1:] if w):
        nxt = hit.group(2).split("/", 1)[0]
        tiers = [w for w in WORD_SPLIT_RE.split(nxt) if w and w.lower() in TIERS]
        if tiers:
            first = "%s %s" % (first, " ".join(tiers))
    return text[:hit.start()] + first + text[hit.end():]


def parse_sku(description, service=None):
    """Identifies the model behind a billing SKU.

    Returns {"key", "name", "product"}, or None when the SKU is not model usage (compute, storage, licenses).
    "product" is set when a product re-bills model usage under its own SKU, for example
    "CodeMender Gemini 3.7 Flash Global Text Input" or "Gemini Enterprise AlphaEvolve Output Tokens (Flash 3.5)".
    """
    if not description or not isinstance(description, str):
        return None
    text = _first_alternative(FOOTNOTE_RE.sub(" ", QUALIFIER_RE.sub(" ", description)))
    parens = PAREN_RE.findall(text)
    original = [w.strip(".") for w in WORD_SPLIT_RE.split(PAREN_RE.sub(" ", text)) if w.strip(".")]
    low = [w.lower() for w in original]
    for_form = False
    product = []
    brand_family = None
    model = None
    model_idx = len(low)
    for i, word in enumerate(low):
        if word in FAMILIES:
            model = _model_words(low, i, for_form)
            if model:
                model_idx = i
                break
            brand_family = brand_family or word
            product.append(original[i])
            continue
        if word == "for":
            for_form = True
            continue
        if word in STOP_WORDS:
            if product and brand_family:
                break  # "Gemini Enterprise AlphaEvolve Output Tokens": the measure ends the product name
            continue
        if word not in GENERIC_WORDS and word not in SKIP_WORDS and not DIGIT_RE.search(word):
            product.append(original[i])
    if model is None:
        for group in parens:
            model = _paren_model(group, brand_family)
            if model:
                break
    if model is None:
        if not (service and _is_model_service(service)):
            return None
        model = [w.lower() for w in WORD_SPLIT_RE.split(service) if w and w.lower() not in SKIP_WORDS]
        product = []
    if (model and model[0] == "gemini" and "tts" not in model
            and ("tts" in low[:model_idx] or "text-to-speech" in (service or "").lower())):
        model = list(model) + ["tts"]
    display_key = _base_id("-".join(model))
    if not display_key:
        return None
    return {"key": normalize_model_id(display_key), "name": display_from_key(display_key),
            "product": " ".join(product) if product else None}


def family_name(description):
    """Model display name for a billing SKU description, or None when the SKU is not model usage."""
    info = parse_sku(description)
    return info["name"] if info else None


def model_key(name):
    key = re.sub(r"\s+", "-", (name or "").strip().lower())
    key = re.sub(r"-{2,}", "-", key).strip("-")
    return key


def display_from_key(key):
    words = []
    for part in (key or "").split("-"):
        if not part:
            continue
        if part in ACRONYMS:
            words.append(ACRONYMS[part])
        elif re.match(r"^\d", part):
            words.append(part)
        else:
            words.append(part[:1].upper() + part[1:])
    return " ".join(words)


def vendor_for(name):
    first = (name or "").split()[0].lower() if name and name.split() else ""
    if first in VENDORS:
        vendor = VENDORS[first]
        if first in ("google", "anthropic", "meta") and len(name.split()) > 1:
            return VENDORS.get(name.split()[1].lower(), vendor)
        return vendor
    return "Partner"


def _base_id(model_id):
    """Normalized model id used for display: resource path, revision, date and release-stage suffixes removed."""
    mid = (model_id or "").strip().lower()
    if "/" in mid:
        mid = mid.rsplit("/", 1)[-1]
    mid = FOOTNOTE_RE.sub("", mid).strip()
    mid = mid.split("@", 1)[0]
    mid = re.sub(r"[\s_]+", "-", mid)
    mid = re.sub(r"-\d{8}$", "", mid)
    mid = re.sub(r"-\d{2}-\d{4}$", "", mid)
    mid = re.sub(r"-(?:preview|experimental|exp(?:-\d+)?|latest)(?=-|$)", "", mid)
    mid = re.sub(r"-\d{2}-\d{4}$", "", mid)
    mid = re.sub(r"-native-image(?=-|$)", "-image", mid)
    if "embedding" not in mid:
        mid = re.sub(r"-\d{3}$", "", mid)
    if mid.startswith("claude-") and "." not in mid:
        mid = re.sub(r"(?<=-)(\d+)-(\d)(?=-|$)", r"\1.\2", mid)
    return re.sub(r"-{2,}", "-", mid).strip("-")


def normalize_model_id(model_id):
    """Normalizes Monitoring, Antigravity, audit log and billing model ids to catalog keys. "X.0" versions
    collapse to "X" so that billing names (Gemini 3.0 Pro) and API ids (gemini-3-pro-preview) merge."""
    return re.sub(r"(?<=-)(\d+)\.0(?=-|$)", r"\1", _base_id(model_id))


def is_non_token_model(model_or_key):
    """True for media/speech model families billed per second, clip, image or minute rather than per token."""
    key = normalize_model_id(str(model_or_key or ""))
    if not key:
        return False
    return key.split("-", 1)[0] in NON_TOKEN_FAMILIES


def display_name_for_id(model_id):
    """Display name for an API model id, keeping the published version format (Gemini 2.0 Flash)."""
    return display_from_key(_base_id(model_id))


def classify_measure(description, unit, pricing_unit=None):
    d = (description or "").lower()
    u = ("%s %s" % (unit or "", pricing_unit or "")).lower()
    if "cach" in d:
        measure = "cached_tokens"
    elif "input" in d:
        measure = "input_tokens"
    elif "output" in d:
        measure = "output_tokens"
    elif "token" in d or "token" in u:
        measure = "tokens"
    elif "image" in d:
        measure = "images"
    elif "second" in d or "video" in d or "second" in u:
        measure = "seconds"
    elif "character" in d or "character" in u:
        measure = "characters"
    elif "request" in d or "call" in d or "request" in u:
        measure = "requests"
    else:
        measure = "other"
    if measure.endswith("tokens"):
        if "second" in u:
            measure = "seconds"
        elif "character" in u:
            measure = "characters"
        elif re.search(r"\bimages?\b", u):
            measure = "images"
        elif any(x in u for x in ("byte", "hour", "month")):
            measure = "other"
    return measure


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------

def billing_rows(ctx, src, rng, per_bucket=True, include_project=None):
    f = billing_fields(src)
    if not (f["sku"] and f["cost"]):
        ctx.warn(src.label, "unsupported_schema", "The billing table is missing sku.description or cost.")
        return None
    bucket = bucket_sql(f["ts"]) if per_bucket else "DATE '1970-01-01'"
    sel_proj = getattr(ctx, "selected_project", "all") or "all"
    proj_clause = (" AND %s = @project" % f["project"]) if (sel_proj != "all" and f.get("project")) else ""
    # Per-bucket rows carry the project so that usage_data can count billed tokens of projects whose traffic the
    # Caps inference logs do not cover (_add_unlogged_remainder).
    want_proj = per_bucket if include_project is None else bool(include_project)
    with_proj = bool(want_proj and f.get("project"))
    sql = ("WITH %s\nSELECT %s AS bucket, %s AS sku, %s AS service, %s AS unit, %s AS pricing_unit, %s"
           "SUM(IFNULL(%s, 0)) AS amount, SUM(IFNULL(%s, 0)) AS cost, %s AS currency\n"
           "FROM bil b WHERE %s AND %s%s\nGROUP BY bucket, sku, service, unit, pricing_unit%s, currency"
           % (src.cte("bil", start="start_ts"), bucket, f["sku"], f["service"] or "CAST(NULL AS STRING)",
              f["unit"] or "CAST(NULL AS STRING)", f["pricing_unit"] or "CAST(NULL AS STRING)",
              ("%s AS project, " % f["project"]) if with_proj else "",
              f["amount"] or "0", f["cost"], f["currency"] or "CAST(NULL AS STRING)", ai_clause(f),
              excluded_clause(f), proj_clause, ", project" if with_proj else ""))
    params = range_params(rng, with_prev=False)
    params["excluded"] = ctx.excluded_patterns
    if sel_proj != "all" and f.get("project"):
        params["project"] = sel_proj
    return ctx.query(sql, params, "model_usage")


def _caps_model_facts(ctx, rng):
    """caps_usage.model_facts with the project of every row (group_by model,surface,project), so usage_data knows
    which projects the inference logs cover for each model. Rows: {model, surface, project, day, requests, input,
    output, cached, total, cost, cost_partial, cost_basis, quota_type, quota_breakdown}; None after a warning."""
    got = caps_usage.facts(ctx, rng, "model,surface,project")
    if got is None:
        return None
    rows = []
    for day, item in got["rows"]:
        model = str(item.get("model") or "").strip()
        surface = str(item.get("surface") or "")
        if not model or surface not in ("antigravity", "gemini_platform", "vertex_ai"):
            continue
        rows.append({"model": model, "surface": "gemini_platform" if surface == "vertex_ai" else surface,
                     "project": str(item.get("project") or "").strip().lower(), "day": day,
                     "requests": to_int(item.get("requests")), "input": to_int(item.get("input_tokens")),
                     "output": to_int(item.get("output_tokens")), "cached": to_int(item.get("cached_tokens")),
                     "total": to_int(item.get("total_tokens")), "cost": item.get("list_cost"),
                     "cost_partial": bool(item.get("cost_partial")), "quota_type": item.get("quota_type"),
                     "quota_breakdown": item.get("quota_breakdown") if isinstance(item.get("quota_breakdown"), dict)
                     else None, "cost_basis": item.get("cost_basis"), **caps_usage.metering(item)})
    sources = got["tokenSources"]
    platform = sources.get("gemini_platform") or sources.get("vertex_ai")
    return {"rows": rows, "platformTokens": platform == "logs", "currency": got.get("currency")}


def usage_data(ctx, rng):
    """Collects and merges all model usage for a range (internal structure).

    With the Caps API configured, the Antigravity part comes from Caps usage facts instead of the local inference-log
    sink, and the Gemini Platform tokens come from Caps when Caps reads them from inference logs (token source
    "logs"); otherwise Cloud Monitoring stays the Gemini Platform token source. Billing export rows (cost, SKUs,
    products, other units) and Monitoring invocations are read as before."""
    bsrc = ctx.billing_source()
    caps = caps_client.client_for(ctx) is not None
    tasks = {}
    if bsrc is not None:
        tasks["billing"] = lambda: billing_rows(ctx, bsrc, rng)
    if not caps:
        tasks["tokens"] = lambda: monitoring.token_counts(ctx, rng.start_ts(), rng.end_ts())
    tasks["invocations"] = lambda: monitoring.invocation_counts(ctx, rng.start_ts(), rng.end_ts())
    if caps:
        # Antigravity tokens come only from the Caps API (without it the model list has billing and Monitoring
        # figures only, like a workspace without the old optional inference-log sink).
        tasks["caps"] = lambda: _caps_model_facts(ctx, rng)
    res = ctx.run(tasks)
    caps_data = None
    if caps:
        ok, caps_data = res["caps"]
        if not ok:
            raise caps_data
    caps_platform = bool(caps_data and caps_data.get("platformTokens"))
    if caps and not caps_platform:
        # Only fall back to Cloud Monitoring token_counts when Caps does not handle platform usage (e.g.
        # inference logs off or Caps outage), avoiding org-scale Monitoring fan-out when Caps is authoritative.
        res["tokens"] = ctx.run({"tokens": lambda: monitoring.token_counts(ctx, rng.start_ts(), rng.end_ts())})["tokens"]
    models = {}
    products = {}
    currency = None

    def model(key, name=None, authoritative=False):
        """Entry for a catalog key. Names from API model ids (authoritative) replace billing-derived names."""
        entry = models.get(key)
        if entry is None:
            entry = {"key": key, "name": name or display_from_key(key), "sources": set(), "billing": {},
                     "mon": None, "inv": None, "agy": {}, "skus": {}, "cost": 0.0, "costDaily": {},
                     "billingTokens": {"input": 0.0, "output": 0.0, "cached": 0.0, "tokens": 0.0},
                     "billingTokenDaily": {}, "billingTokenDailyByKind": {}, "other": {}, "named": authoritative,
                     "unmonitoredTokens": {"input": 0.0, "output": 0.0, "cached": 0.0, "tokens": 0.0},
                     "unmonitoredDaily": {}, "unmonitoredDailyByKind": {}, "logs": {},
                     "monitoredByProject": {}, "loggedProjects": set(),
                     "capsQuota": [], "capsCurrency": None, "metering": [], "factBasis": False}
            models[key] = entry
        elif name and authoritative and not entry["named"]:
            entry["name"] = name
            entry["named"] = True
        return entry

    status = {"billing": bsrc is not None, "monitoring": False, "invocations": False, "agy": False, "logs": False}
    if "billing" in res:
        ok, rows = res["billing"]
        if ok and rows is not None:
            ctx.add_source(bsrc.label)
            filtered_rows = []
            for row in rows:
                sku = row.get("sku") or ""
                service = row.get("service") or ""
                if is_excluded(sku, ctx.excluded_patterns) or is_excluded(service, ctx.excluded_patterns):
                    continue
                if parse_sku(sku, service) is None:
                    continue  # not model usage (compute, storage, licenses): reported by FinOps only
                filtered_rows.append(row)
            from . import finops as finops_service
            norm_rows, norm_ccy = finops_service.normalize_currency_rows(
                ctx, filtered_rows, ("cost",), source_label=bsrc.label)
            if norm_ccy:
                currency = norm_ccy
            for row in norm_rows:
                sku = row.get("sku") or ""
                service = row.get("service") or ""
                info = parse_sku(sku, service)
                if info is None:
                    continue
                currency = currency or row.get("currency")
                cost = to_float(row.get("cost")) or 0.0
                amount = to_float(row.get("amount")) or 0.0
                measure = classify_measure(sku, row.get("unit"), row.get("pricing_unit"))
                day = row.get("bucket")
                if info["product"]:
                    # Product SKUs re-bill the underlying model usage under the product's own SKU. Their cost
                    # is reported per product and their tokens are never added to the model totals.
                    prod = products.setdefault(info["product"].lower(), {
                        "name": info["product"], "cost": 0.0, "tokens": 0.0, "models": {}})
                    prod["cost"] += cost
                    prod["models"][info["key"]] = info["name"]
                    if measure.endswith("tokens"):
                        prod["tokens"] += amount
                    continue
                entry = model(info["key"], info["name"])
                entry["sources"].add("billing")
                entry["cost"] += cost
                entry["costDaily"][day] = entry["costDaily"].get(day, 0.0) + cost
                sku_entry = entry["skus"].setdefault((sku, service, measure, row.get("unit")),
                                                     {"amount": 0.0, "cost": 0.0})
                sku_entry["amount"] += amount
                sku_entry["cost"] += cost
                if measure.endswith("tokens"):
                    slot = {"input_tokens": "input", "output_tokens": "output", "cached_tokens": "cached"}.get(
                        measure, "tokens")
                    entry["billingTokens"][slot] += amount
                    entry["billingTokenDaily"][day] = entry["billingTokenDaily"].get(day, 0.0) + amount
                    b_dbk = entry["billingTokenDailyByKind"].setdefault(
                        day, {"input": 0.0, "output": 0.0, "cached": 0.0, "tokens": 0.0})
                    b_dbk[slot] += amount
                    if not _monitored_service(service):
                        entry["unmonitoredTokens"][slot] += amount
                        entry["unmonitoredDaily"][day] = entry["unmonitoredDaily"].get(day, 0.0) + amount
                        u_dbk = entry["unmonitoredDailyByKind"].setdefault(
                            day, {"input": 0.0, "output": 0.0, "cached": 0.0, "tokens": 0.0})
                        u_dbk[slot] += amount
                    elif row.get("project"):
                        p_dbk = entry["monitoredByProject"].setdefault(
                            str(row["project"]).strip().lower(), {}).setdefault(
                            day, {"input": 0.0, "output": 0.0, "cached": 0.0, "tokens": 0.0})
                        p_dbk[slot] += amount
                else:
                    entry["other"][measure] = entry["other"].get(measure, 0.0) + amount
        elif not ok:
            status["billing"] = False
            ctx.warn_error(bsrc.label, rows, "The billing export table")
        else:
            status["billing"] = False
    label_tokens = "monitoring:%s" % monitoring.TOKEN_METRIC
    if caps_platform:
        pass  # Gemini Platform tokens come from the Caps API (inference logs); Monitoring would count them again
    else:
        ok, value = res["tokens"]
        if ok:
            status["monitoring"] = True
            counts, split = value
            if counts:
                ctx.add_source(label_tokens)
            for raw_id, entry_counts in counts.items():
                key = normalize_model_id(raw_id)
                if not key:
                    continue
                entry = model(key, display_name_for_id(raw_id), authoritative=True)
                entry["sources"].add("monitoring")
                mon = entry["mon"] or {"input": 0, "output": 0, "cached": 0, "total": 0, "daily": {}, "dailyByKind": {}}
                for slot in ("input", "output", "cached"):
                    mon[slot] += sum((entry_counts.get(slot) or {}).values())
                for slot in ("input", "output", "cached", "other"):
                    for day, v in (entry_counts.get(slot) or {}).items():
                        dbk = mon["dailyByKind"].setdefault(day, {"input": 0, "output": 0, "cached": 0, "other": 0})
                        dbk[slot] += v
                mon["total"] += sum((entry_counts.get("total") or {}).values())
                for day, v in (entry_counts.get("total") or {}).items():
                    mon["daily"][day] = mon["daily"].get(day, 0) + v
                entry["mon"] = mon
            if not split:
                ctx.warn(label_tokens, "partial_data", "Input and output token split is not available from Monitoring.")
        else:
            ctx.warn_error(label_tokens, value, "Cloud Monitoring token metrics")
    ok, value = res["invocations"]
    label_inv = "monitoring:%s" % monitoring.INVOCATION_METRIC
    if ok:
        status["invocations"] = True
        if value:
            ctx.add_source(label_inv)
        for raw_id, inv in value.items():
            key = normalize_model_id(raw_id)
            if not key:
                continue
            entry = model(key, display_name_for_id(raw_id), authoritative=True)
            entry["sources"].add("monitoring")
            cur = entry["inv"] or {"invocations": 0, "errors": 0, "daily": {}, "dailyErrors": {}}
            cur["invocations"] += inv["invocations"]
            cur["errors"] += inv["errors"]
            for day, v in (inv.get("daily") or {}).items():
                cur["daily"][day] = cur["daily"].get(day, 0) + v
            for day, v in (inv.get("dailyErrors") or {}).items():
                cur["dailyErrors"][day] = cur["dailyErrors"].get(day, 0) + v
            entry["inv"] = cur
    else:
        ctx.warn_error(label_inv, value, "Cloud Monitoring invocation metrics")
    if caps and caps_data is not None:
        _merge_caps_facts(caps_data, model, status, caps_platform)
        active_pids = [r["project"] for r in caps_data.get("rows") or () if r.get("project")]
        if active_pids:
            _base.note_active_projects(ctx, active_pids)
    for entry in models.values():
        _add_unlogged_remainder(entry)
    for entry in models.values():
        if is_excluded(entry["key"].replace("-", " "), ctx.excluded_patterns):
            entry["excluded"] = True
    models = {k: v for k, v in models.items() if not v.get("excluded")}
    return {"models": models, "products": products, "currency": currency or "USD", "status": status,
            "capsApi": caps and caps_data is not None}


def _monitored_service(service):
    """True when the billing service reports tokens to the Gemini Platform publisher metrics in Cloud Monitoring
    (Gemini Platform, Cloud Text-to-Speech Gemini voices, and partner models served on Gemini Platform).
    Gemini API (generativelanguage) traffic is not."""
    name = (service or "").strip().lower()
    # The billing export may name Gemini Platform by its former service name.
    return (name == "vertex ai" or "agent platform" in name or "gemini platform" in name or "text-to-speech" in name
            or _is_model_service(service))


def _merge_caps_facts(caps_data, model, status, platform_tokens):
    """Adds Caps API usage facts (caps_usage.model_facts) to the model entries: Antigravity tokens into the per-day
    "agy" slot (as the local inference-log sink did), Gemini Platform tokens into the per-day "logs" slot when Caps
    reads them from inference logs. Input is stored without the cached part, like the Monitoring slots, and Caps
    authoritative `list_cost` + `quota_breakdown` are preserved."""
    status["agy"] = True
    if platform_tokens:
        status["logs"] = True
    caps_ccy = caps_data.get("currency")
    for row in caps_data.get("rows") or []:
        key = normalize_model_id(row["model"])
        if not key:
            continue
        day = row["day"]
        rcost = row.get("cost")
        has_cost = isinstance(rcost, (int, float)) and not isinstance(rcost, bool)
        cached = int(row.get("cached") or 0)
        inp = int(row.get("input") or 0)
        outp = int(row.get("output") or 0)
        tot = int(row.get("total") or 0)
        # What the cost of this row is based on. None: nothing was priced (failed calls only, or no token count).
        basis = caps_usage.cost_basis(row.get("cost_basis")) if has_cost and (tot > 0 or rcost > 0) else None
        if row["surface"] == "antigravity":
            entry = model(key, display_name_for_id(row["model"]), authoritative=True)
            entry["sources"].add("antigravity")
            entry["metering"].append(row)
            entry["factBasis"] = entry["factBasis"] or bool(row.get("cost_basis"))
            if caps_ccy:
                entry["capsCurrency"] = caps_ccy
            agy = entry["agy"].setdefault(
                day,
                {"tokens": 0, "prompt": 0, "candidate": 0, "cached": 0, "cost": 0.0,
                 "hasCost": False, "costComplete": True, "bases": set()},
            )
            if basis:
                agy["bases"].add(basis)
            agy["tokens"] += tot
            agy["prompt"] += max(0, inp - cached)
            agy["cached"] += cached
            agy["candidate"] += outp
            if has_cost:
                agy["cost"] = round(agy["cost"] + float(rcost), 6)
                agy["hasCost"] = True
            elif tot > 0:
                agy["costComplete"] = False
            if row.get("cost_partial"):
                agy["costComplete"] = False
            if not (tot or row.get("requests") or rcost):
                continue    # failed calls only: no usage to split into included quota and overage
            raw_qb = row.get("quota_breakdown")
            if isinstance(raw_qb, dict):
                nqb = caps_usage.normalize_caps_quota_breakdown(raw_qb)
                if nqb is not None:
                    entry["capsQuota"].append(nqb)
            elif row.get("quota_type") == "included_quota" or (has_cost and float(rcost) == 0.0 and tot > 0):
                entry["capsQuota"].append(caps_usage.normalize_caps_quota_breakdown({
                    "mode": "overage_only",
                    "exclude_included_quota": True,
                    "included_quota": {
                        "requests": int(row.get("requests") or 0),
                        "input_tokens": inp, "output_tokens": outp,
                        "cached_tokens": cached, "total_tokens": tot,
                        "list_cost": None, "billed_cost": 0.0, "waived_cost": 0.0,
                    },
                    "overage": {
                        "requests": 0, "input_tokens": 0, "output_tokens": 0,
                        "cached_tokens": 0, "total_tokens": 0,
                        "list_cost": 0.0, "billed_cost": 0.0,
                    },
                }))
            elif row.get("quota_type") == "overage":
                entry["capsQuota"].append(caps_usage.normalize_caps_quota_breakdown({
                    "mode": "overage_only",
                    "exclude_included_quota": True,
                    "included_quota": {
                        "requests": 0, "input_tokens": 0, "output_tokens": 0,
                        "cached_tokens": 0, "total_tokens": 0,
                        "list_cost": 0.0, "billed_cost": 0.0, "waived_cost": 0.0,
                    },
                    "overage": {
                        "requests": int(row.get("requests") or 0),
                        "input_tokens": inp, "output_tokens": outp,
                        "cached_tokens": cached, "total_tokens": tot,
                        "list_cost": float(rcost) if has_cost else None,
                        "billed_cost": float(rcost) if has_cost else None,
                    },
                }))
        elif platform_tokens:
            entry = model(key, display_name_for_id(row["model"]), authoritative=True)
            entry["sources"].add("logs")
            entry["factBasis"] = entry["factBasis"] or bool(row.get("cost_basis"))
            if tot > 0 or inp > 0 or outp > 0:
                entry["loggedProjects"].add(row.get("project") or "")
            if caps_ccy:
                entry["capsCurrency"] = caps_ccy
            slot = entry["logs"].setdefault(
                day,
                {"input": 0, "output": 0, "cached": 0, "total": 0, "cost": 0.0,
                 "hasCost": False, "costComplete": True, "bases": set()},
            )
            if basis:
                slot["bases"].add(basis)
            slot["input"] += max(0, inp - cached)
            slot["output"] += outp
            slot["cached"] += cached
            slot["total"] += tot
            if has_cost:
                slot["cost"] = round(slot["cost"] + float(rcost), 6)
                slot["hasCost"] = True
            elif tot > 0:
                slot["costComplete"] = False
            if row.get("cost_partial"):
                slot["costComplete"] = False


def _add_unlogged_remainder(entry):
    """Sets entry["unloggedDailyByKind"] ({day: {"input", "output", "cached", "tokens"}}) for a model whose Gemini
    Platform tokens come from Caps inference logs ("logs", no Monitoring): the billed Gemini Platform tokens (billing
    token SKUs of monitored services) of the projects that have no inference-log rows for this model in the range.

    The inference-log sink can be missing in a project (live E2E 2026-12-03: spoke-project billed 19,724
    gemini-2.5-flash tokens with no log rows). A single-project view of such a project shows its billed tokens; the
    all-projects view used the logs of the other projects only and showed fewer tokens than that single project. With
    the per-project rule (logs where a project has them, billed tokens where it has none) the all-projects figure is
    the sum of the single-project figures, so it is never lower than any of them. Projects with logs keep their
    logged figures (billing and log token counts are not mixed for the same project). Without a project column in the
    billing export, or Caps rows without a project, nothing is added (the previous behavior)."""
    entry["unloggedDailyByKind"] = {}
    if entry.get("mon") is not None or not entry.get("logs"):
        return
    logged = entry.get("loggedProjects") or set()
    if "" in logged:
        return  # Caps rows without a project: coverage per project is unknown
    out = {}
    for project, days in (entry.get("monitoredByProject") or {}).items():
        if project in logged:
            continue
        for day, dbk in days.items():
            slot = out.setdefault(day, {"input": 0, "output": 0, "cached": 0, "tokens": 0})
            for k in slot:
                slot[k] += int(round(float(dbk.get(k) or 0)))
    entry["unloggedDailyByKind"] = out
    if out:
        entry["sources"].add("billing")


def _model_tokens(entry):
    """Token figures for one model. Monitoring covers Gemini Platform traffic; billing token SKUs of services that
    Monitoring does not report (Gemini API) are added on top. With the Caps API, Gemini Platform tokens from inference
    logs ("logs") take Monitoring's place. Without either, all billing token SKUs are used. Antigravity inference
    tokens (including cached tokens) are added in every case."""
    agy_total = sum(v["tokens"] for v in entry["agy"].values())
    agy_prompt = sum(v["prompt"] for v in entry["agy"].values())
    agy_cand = sum(v["candidate"] for v in entry["agy"].values())
    agy_cached = sum(v.get("cached", 0) for v in entry["agy"].values())
    logs = entry.get("logs") or {}
    if entry["mon"] is not None:
        mon = entry["mon"]
        u = entry["unmonitoredTokens"]
        extra = u["input"] + u["output"] + u["cached"] + u["tokens"]
        tokens = {"input": int(mon["input"] + u["input"]) + agy_prompt,
                  "output": int(mon["output"] + u["output"]) + agy_cand,
                  "cached": int(mon["cached"] + u["cached"]) + agy_cached,
                  "total": int(mon["total"] + extra) + agy_total}
        source = "mixed" if extra else "monitoring"
    elif logs:
        u = entry["unmonitoredTokens"]
        r = {k: sum(v.get(k, 0) for v in (entry.get("unloggedDailyByKind") or {}).values())
             for k in ("input", "output", "cached", "tokens")}
        extra = u["input"] + u["output"] + u["cached"] + u["tokens"] + r["input"] + r["output"] + r["cached"] + r["tokens"]
        sums = {k: sum(v[k] for v in logs.values()) for k in ("input", "output", "cached", "total")}
        tokens = {"input": int(sums["input"] + u["input"] + r["input"]) + agy_prompt,
                  "output": int(sums["output"] + u["output"] + r["output"]) + agy_cand,
                  "cached": int(sums["cached"] + u["cached"] + r["cached"]) + agy_cached,
                  "total": int(sums["total"] + extra) + agy_total}
        source = "logs"
    else:
        b = entry["billingTokens"]
        tokens = {"input": int(b["input"]) + agy_prompt, "output": int(b["output"]) + agy_cand,
                  "cached": int(b["cached"]) + agy_cached,
                  "total": int(b["input"] + b["output"] + b["cached"] + b["tokens"]) + agy_total}
        source = "billing" if (b["input"] or b["output"] or b["cached"] or b["tokens"]) else None
    return tokens, source


def _daily_tokens(entry):
    daily = {}
    if entry["mon"] is not None:
        for day, v in entry["mon"]["daily"].items():
            daily[day] = daily.get(day, 0) + v
        for day, v in entry["unmonitoredDaily"].items():
            daily[day] = daily.get(day, 0) + v
    elif entry.get("logs"):
        for day, v in entry["logs"].items():
            daily[day] = daily.get(day, 0) + v["total"]
        for day, v in entry["unmonitoredDaily"].items():
            daily[day] = daily.get(day, 0) + v
        for day, v in (entry.get("unloggedDailyByKind") or {}).items():
            daily[day] = daily.get(day, 0) + v["input"] + v["output"] + v["cached"] + v["tokens"]
    else:
        for day, v in entry["billingTokenDaily"].items():
            daily[day] = daily.get(day, 0) + v
    for day, v in entry["agy"].items():
        daily[day] = daily.get(day, 0) + v["tokens"]
    return daily


def _first_seen(entry):
    days = set(entry["costDaily"]) | set(entry["billingTokenDaily"]) | set(entry["agy"])
    days |= {d for d, v in (entry.get("logs") or {}).items() if v.get("total")}
    if entry["mon"]:
        days |= {d for d, v in entry["mon"]["daily"].items() if v}
    days = [d for d in days if isinstance(d, dt.date)]
    return min(days) if days else None


def _catalog_range(ctx, today):
    return timeutil.DateRange(today - dt.timedelta(days=89), today, "day", ctx.tz_name)


def _recently_started(ctx, keys, today):
    """Keys whose first usage within the last 90 days falls inside the new-model window."""
    rng = _catalog_range(ctx, today)
    try:
        data = ctx.memo("models_usage", rng, lambda c: usage_data(c, rng))
    except Exception:  # pylint: disable=broad-except
        LOG.warning("model first-seen lookup failed; newly observed models join the baseline")
        return set()
    recent = set()
    for key in keys:
        entry = (data.get("models") or {}).get(key)
        first = _first_seen(entry) if entry else None
        if first is not None and (today - first).days < NEW_MODEL_DAYS:
            recent.add(key)
    return recent


def model_flags(ctx, keys, *, record=False):
    """Returns ({key: enabled}, {key: isNew}). Only records newly seen keys (and runs the 90-day baseline scan)
    when `record=True` for an authenticated non-guest admin, so GET requests never mutate settings."""
    cat = ctx.settings["model_catalog"]
    disabled = set(cat.get("disabled_models") or [])
    known = cat.get("known_models") or []
    today = timeutil.today_in(ctx.tz_name)
    ident = getattr(ctx, "identity", None)
    can_record = bool(record and ident is not None and getattr(ident, "can_write", False) and
                      getattr(ident, "auth_mode", "") != "guest")
    if keys and can_record and ctx.app is not None and getattr(ctx.app, "settings", None) is not None:
        new_keys = [k for k in keys if k not in {e.get("key") for e in known if isinstance(e, dict)}]
        if new_keys:
            recent = _recently_started(ctx, new_keys, today) if known else set()
            known = ctx.app.settings.record_models(new_keys, today.isoformat(),
                                                   bool(cat.get("auto_enable_new_models", True)), recent=recent)
            if not cat.get("auto_enable_new_models", True):
                disabled |= {e.get("key") for e in known if isinstance(e, dict) and e.get("key") in new_keys
                             and not e.get("baseline")}
    known_map = {e.get("key"): e for e in known if isinstance(e, dict)}
    enabled = {}
    is_new = {}
    for key in keys:
        enabled[key] = key not in disabled
        entry = known_map.get(key)
        flag = False
        if entry and not entry.get("baseline"):
            try:
                detected = dt.date.fromisoformat(str(entry.get("detectedAt"))[:10])
                flag = (today - detected).days < NEW_MODEL_DAYS
            except ValueError:
                flag = False
        is_new[key] = flag
    return enabled, is_new


def _has_caps_cost(entry):
    """True when every Antigravity (and when Monitoring is absent, logs) day slot has authoritative Caps `list_cost`."""
    agy_slots = list((entry.get("agy") or {}).values())
    log_slots = list((entry.get("logs") or {}).values()) if entry.get("mon") is None else []
    caps_slots = agy_slots + log_slots
    if not caps_slots:
        return False
    return all(bool(s.get("hasCost")) and bool(s.get("costComplete", True)) for s in caps_slots)


def _caps_currency_scale(entry, est_currency, est_fx, ctx=None):
    """Multiplier converting `entry["capsCurrency"]` to `est_currency` via USD pivot, or None when FX is unavailable
    (never returns 1.0 for mismatched currencies)."""
    caps_ccy = str(entry.get("capsCurrency") or "USD").strip().upper()
    target = str(est_currency or "USD").strip().upper()
    if caps_ccy == target:
        return 1.0

    def _usd_to(ccy):
        if ccy == "USD":
            return 1.0
        if ccy == target and isinstance(est_fx, dict):
            fx_ccy = str(est_fx.get("currency") or target).strip().upper()
            if fx_ccy == ccy:
                try:
                    rate = float(est_fx.get("rate"))
                    if math.isfinite(rate) and rate > 0:
                        return rate
                except (TypeError, ValueError):
                    pass
        if ctx is not None:
            from . import pricing_sync
            info = pricing_sync.fx_rate(ctx, ccy)
            if isinstance(info, dict):
                try:
                    rate = float(info.get("rate"))
                    if math.isfinite(rate) and rate > 0:
                        return rate
                except (TypeError, ValueError):
                    pass
        return None

    r_caps = _usd_to(caps_ccy)
    r_target = _usd_to(target)
    if r_caps is not None and r_target is not None:
        return r_target / r_caps
    return None


def _estimated_model_cost(entry, rate, caps_scale=1.0):
    """Returns (total_cost, {day: cost}) for one model entry. Prefers authoritative Caps API `list_cost` on Antigravity
    and log slots when complete (already accounting for cached-token discounts, tiers, and included-quota waivers), and
    falls back to per-1M rates with explicit cached-token pricing. When `caps_scale` is None, unconvertible Caps costs
    are omitted (never mixed at 1:1)."""
    inp_r = float((rate or {}).get("input") or 0.0) / 1_000_000.0
    out_r = float((rate or {}).get("output") or 0.0) / 1_000_000.0
    has_cache_r = bool(rate) and rate.get("cached") is not None
    cache_r = (float(rate.get("cached") or 0.0) / 1_000_000.0) if has_cache_r else inp_r
    daily = {}
    if rate and entry.get("mon") is not None:
        dbk_map = entry["mon"].get("dailyByKind") or {}
        if dbk_map:
            for day, dbk in dbk_map.items():
                c = ((dbk.get("input", 0) + dbk.get("other", 0)) * inp_r
                     + dbk.get("output", 0) * out_r + dbk.get("cached", 0) * cache_r)
                daily[day] = daily.get(day, 0.0) + c
        else:
            for day, v in (entry["mon"].get("daily") or {}).items():
                daily[day] = daily.get(day, 0.0) + v * inp_r
    for day, agy in (entry.get("agy") or {}).items():
        if caps_scale is not None and agy.get("hasCost") and agy.get("costComplete", True):
            daily[day] = daily.get(day, 0.0) + float(agy["cost"]) * caps_scale
        elif rate:
            prompt = agy.get("prompt", 0)
            cand = agy.get("candidate", 0)
            cached = agy.get("cached", 0)
            rem = max(0, agy.get("tokens", 0) - prompt - cand - cached)
            daily[day] = daily.get(day, 0.0) + prompt * inp_r + cached * cache_r + (cand + rem) * out_r
    if entry.get("mon") is None:
        for day, slot in (entry.get("logs") or {}).items():
            if caps_scale is not None and slot.get("hasCost") and slot.get("costComplete", True):
                daily[day] = daily.get(day, 0.0) + float(slot["cost"]) * caps_scale
            elif rate:
                daily[day] = daily.get(day, 0.0) + (slot.get("input", 0) * inp_r + slot.get("output", 0) * out_r
                                                    + slot.get("cached", 0) * cache_r)
    return sum(daily.values()), daily


def _priced_basis(entry):
    """costBasis of _estimated_model_cost: what the Caps API says for the days it priced completely, the list price for
    the tokens priced here (Cloud Monitoring, days with an unpriced row), and "mixed" when both or several apply."""
    slots = list((entry.get("agy") or {}).values())
    bases = set()
    if entry.get("mon") is not None:
        if entry["mon"].get("total"):
            bases.add("list_price")
    else:
        slots += list((entry.get("logs") or {}).values())
    for slot in slots:
        if slot.get("hasCost") and slot.get("costComplete", True):
            bases |= slot["bases"] - {"unpriced"}
        elif slot.get("tokens") or slot.get("total"):
            bases.add("list_price")
    return "list_price" if not bases else (bases.pop() if len(bases) == 1 else "mixed")


def _model_quota_and_basis(entry, cost, billing_mode, estimate_mode):
    caps_q = entry.get("capsQuota") or []
    qb = caps_usage.merge_quota_breakdowns(caps_q) if caps_q else None
    if qb is not None and not (qb["excludeIncludedQuota"] and qb["hasIncluded"]):
        # The quota split alone does not say how the usage was priced; the facts do.
        qb["costBasis"] = _priced_basis(entry)
    if billing_mode:
        return "billing_export", qb
    if qb is not None:
        basis = qb["costBasis"] if (cost is not None or qb.get("hasIncluded")) else "unpriced"
        return basis, qb
    if estimate_mode and not _only_failed(entry):
        return (_priced_basis(entry) if cost is not None else "unpriced"), None
    return None, None


def _reported_skus(entry, basis, cost, tokens, skus):
    """The estimated SKU lines of a model, which are tokens x list price, when the Caps API priced it another way:
    one line with the cost Google logged, or token lines without amounts that would not add up to the model's cost."""
    if basis == "server_reported" and cost is not None:
        return [{"sku": "%s — Google-logged cost (Estimated)" % entry["name"], "service": "Gemini Platform",
                 "priceSource": "server_reported",
                 "measure": "tokens", "unit": "tokens", "amount": tokens["total"], "cost": money(cost)}]
    if basis not in ("contract_price", "mixed") or cost is None or entry.get("capsQuota") and any(
            q["excludeIncludedQuota"] and q["hasIncluded"] for q in entry["capsQuota"]):
        return skus
    listed = sum(s["cost"] or 0.0 for s in skus)
    if abs(listed - cost) <= max(0.01, 0.01 * cost):
        return skus
    return [dict(s, cost=None) for s in skus]


def _only_failed(entry):
    """A model id that appears in failed Antigravity calls only (a retired or mistyped name, for example). It is listed
    with its failed calls but never recorded in the model catalog as a new model."""
    rows = entry.get("metering") or ()
    return bool(rows) and entry["sources"] == {"antigravity"} and entry["inv"] is None and not any(
        r.get("requests") or r.get("total") for r in rows)


def build_usage(ctx, rng, data=None):
    data = data or usage_data(ctx, rng)
    entries = data["models"]
    enabled, is_new = model_flags(ctx, sorted(k for k, e in entries.items() if not _only_failed(e)))
    disabled = set((ctx.settings.get("model_catalog") or {}).get("disabled_models") or ())
    status = data["status"]
    any_tokens = bool(status["monitoring"] or status["billing"] or status["agy"] or status.get("logs"))
    any_source = any_tokens or bool(status["invocations"])
    estimate_mode = bool(not status["billing"] and any_tokens)
    rates_map = {}
    est_currency = data["currency"]
    est_fx = None
    if estimate_mode:
        from . import pricing_sync
        rates_map, est_currency, est_fx = pricing_sync.effective_token_rates(ctx)
    models = []
    est_daily_by_key = {}
    totals_tokens = {"input": 0, "output": 0, "cached": 0, "total": 0}
    total_cost = 0.0
    any_priced_cost = False
    total_inv = 0
    token_sources = set()
    for key, entry in entries.items():
        tokens, tsource = _model_tokens(entry)
        if tsource == "mixed":
            token_sources.update(("monitoring", "billing"))
        elif tsource:
            token_sources.add(tsource)
        if status["billing"]:
            cost = round(entry["cost"], 6)
            skus_out = sorted(({"sku": sku, "service": display_service(service), "measure": measure, "unit": unit,
                                "amount": round(v["amount"], 3), "cost": money(v["cost"])}
                               for (sku, service, measure, unit), v in entry["skus"].items()),
                              key=lambda s: -(s["cost"] or 0))
        elif estimate_mode:
            from . import pricing_sync
            if is_non_token_model(key):
                cost = None
                skus_out = []
            else:
                _, rate_info = pricing_sync.lookup_model_rate(rates_map, key, pricing_sync.model_aliases(ctx))
                raw_has_caps = _has_caps_cost(entry)
                caps_scale = _caps_currency_scale(entry, est_currency, est_fx, ctx=ctx)
                if caps_scale is None and raw_has_caps:
                    caps_ccy = str(entry.get("capsCurrency") or "USD").strip().upper()
                    ctx.warn("pricing:fx", "currency_mismatch",
                             "Caps API cost currency (%s) could not be converted to %s without exchange rates; "
                             "unconvertible Caps costs were omitted." % (caps_ccy, est_currency))
                est_val, est_daily = _estimated_model_cost(entry, rate_info, caps_scale=caps_scale)
                est_daily_by_key[key] = est_daily
                has_caps = raw_has_caps and caps_scale is not None
                cost = round(est_val, 6) if (rate_info or has_caps) else None
                skus_out = []
                if rate_info:
                    waived_all = bool(cost == 0.0 and entry.get("capsQuota") and
                                      all(q.get("costBasis") == "included_quota" for q in entry["capsQuota"]))
                    for slot, measure, label in (("input", "input_tokens", "Input Tokens"),
                                                 ("output", "output_tokens", "Output Tokens"),
                                                 ("cached", "cached_tokens", "Context Cache Tokens")):
                        if tokens[slot]:
                            unit = rate_info.get(slot)
                            if waived_all:
                                sku_cost = 0.0
                            else:
                                sku_cost = money(tokens[slot] * unit / 1_000_000.0) if unit is not None else None
                            skus_out.append({"sku": "%s — %s (Estimated)" % (entry["name"], label),
                                             "service": "Gemini Platform", "measure": measure, "unit": "tokens",
                                             "amount": tokens[slot], "cost": sku_cost})
                    skus_out.sort(key=lambda s: -(s["cost"] or 0))
        else:
            cost = None
            skus_out = []
        cost_basis_val, qb_val = _model_quota_and_basis(entry, cost, bool(status["billing"]), estimate_mode)
        if not status["billing"]:    # also without a list price: the logged cost of a new model is known
            skus_out = _reported_skus(entry, cost_basis_val, cost, tokens, skus_out)
        inv = entry["inv"]
        item = {"key": key, "name": entry["name"], "vendor": vendor_for(entry["name"]),
                "enabled": enabled.get(key, key not in disabled), "isNew": is_new.get(key, False),
                "sources": sorted(entry["sources"]), "tokens": tokens,
                "invocations": inv["invocations"] if inv else None,
                "errorRate": ratio(inv["errors"], inv["invocations"]) if inv else None,
                "otherUsage": [{"unit": m, "amount": round(entry["other"][m], 3)} for m in OTHER_MEASURES
                               if entry["other"].get(m)],
                "cost": money(cost) if cost is not None else None,
                "costEstimated": estimate_mode,
                "costBasis": cost_basis_val,
                "quotaBreakdown": qb_val,
                "share": None, **caps_usage.sum_metering(entry.get("metering")),
                "skus": skus_out}
        models.append(item)
        if item["enabled"]:
            for slot in totals_tokens:
                totals_tokens[slot] += tokens[slot]
            if cost is not None:
                total_cost += cost
                any_priced_cost = True
            total_inv += inv["invocations"] if inv else 0
    has_cost = bool(status["billing"] or (estimate_mode and any_priced_cost))
    for item in models:
        if item["enabled"] and has_cost and total_cost:
            item["share"] = ratio(item["cost"] or 0.0, total_cost)
    models.sort(key=lambda m: (-(m["cost"] or 0), -m["tokens"]["total"], m["key"]))
    enabled_entries = [entries[m["key"]] for m in models if m["enabled"]]
    token_series = []
    cost_series = []
    for entry in enabled_entries:
        daily = _daily_tokens(entry)
        token_series.append(timeutil.series(entry["key"], entry["name"],
                                            timeutil.fold(rng, list(daily.items()), int)))
        if status["billing"]:
            cost_series.append(timeutil.series(entry["key"], entry["name"],
                                               [round(v, 2) for v in timeutil.fold(rng, list(entry["costDaily"].items()))]))
        elif estimate_mode:
            est_d = est_daily_by_key.get(entry["key"]) or {}
            cost_series.append(timeutil.series(entry["key"], entry["name"],
                                               [round(v, 2) for v in timeutil.fold(rng, list(est_d.items()))]))
    if not any_tokens:
        token_source = None
        totals_tokens = {"input": None, "output": None, "cached": None, "total": None}
        for item in models:
            item["tokens"] = {"input": None, "output": None, "cached": None, "total": None}
    elif token_sources == {"monitoring"}:
        token_source = "monitoring"
    elif "monitoring" in token_sources:
        token_source = "mixed"
    elif "logs" in token_sources:
        token_source = "logs"  # Caps API usage logs (Antigravity and Gemini Platform inference logs)
    elif not token_sources:
        token_source = "monitoring" if status["monitoring"] else ("logs" if status.get("logs") or (
            status["agy"] and not status["billing"] and data.get("capsApi")) else "billing")
    else:
        token_source = "billing"
    products = None
    product_cost = None
    if status["billing"]:
        products = []
        for prod in (data.get("products") or {}).values():
            products.append({"name": prod["name"], "cost": money(prod["cost"]),
                             "tokens": int(round(prod["tokens"])),
                             "models": [{"key": k, "name": entries[k]["name"] if k in entries else name}
                                        for k, name in sorted(prod["models"].items())]})
        products.sort(key=lambda p: (-(p["cost"] or 0), p["name"]))
        product_cost = money(sum(p["cost"] for p in (data.get("products") or {}).values()))
    cost_source = "billing_export" if status["billing"] else ("token_estimate" if estimate_mode else None)
    # Aggregates, lists and timelines are null unless a contributing source succeeded.
    return {"currency": est_currency if estimate_mode else data["currency"],
            "costSource": cost_source,
            "fx": est_fx if estimate_mode else None,
            "models": models if any_source else None,
            "totals": {"tokens": totals_tokens,
                       "cost": money(total_cost) if has_cost else None,
                       "costEstimated": estimate_mode,
                       "productCost": product_cost,
                       **caps_usage.sum_metering(m for m in models if m["enabled"]),
                       "invocations": total_inv if status["invocations"] else None,
                       "modelsTracked": sum(1 for m in models if m["enabled"]) if any_source else None,
                       "modelsDiscovered": len(models) if any_source else None},
            "products": products,
            "tokenTrend": timeutil.timeline(rng, token_series) if any_tokens else None,
            "costTrend": timeutil.timeline(rng, cost_series) if has_cost else None,
            "tokenSource": token_source}


def usage(ctx):
    rng = ctx.range
    data = ctx.memo("models_usage", rng, lambda c: usage_data(c, rng))
    return build_usage(ctx, rng, data)


def _daily_tokens_by_kind(entry):
    """Per-day {"input", "output", "cached", "total"} token counts for one model entry."""
    daily = {}

    def add(day, inp=0, outp=0, cached=0, extra=0):
        if day is None:
            return
        slot = daily.setdefault(day, {"input": 0, "output": 0, "cached": 0, "total": 0})
        slot["input"] += int(inp or 0)
        slot["output"] += int(outp or 0)
        slot["cached"] += int(cached or 0)
        slot["total"] += int((inp or 0) + (outp or 0) + (cached or 0) + (extra or 0))

    if entry["mon"] is not None:
        dbk_map = entry["mon"].get("dailyByKind") or {}
        if dbk_map:
            for day, dbk in dbk_map.items():
                add(day, dbk.get("input", 0) + dbk.get("other", 0), dbk.get("output", 0), dbk.get("cached", 0))
        else:
            for day, v in (entry["mon"].get("daily") or {}).items():
                add(day, extra=v)
        for day, dbk in (entry.get("unmonitoredDailyByKind") or {}).items():
            add(day, dbk.get("input", 0), dbk.get("output", 0), dbk.get("cached", 0), dbk.get("tokens", 0))
    elif entry.get("logs"):
        for day, slot in entry["logs"].items():
            inp, outp, cached = slot.get("input", 0), slot.get("output", 0), slot.get("cached", 0)
            rem = max(0, slot.get("total", 0) - inp - outp - cached)
            add(day, inp, outp, cached, rem)
        for day, dbk in (entry.get("unmonitoredDailyByKind") or {}).items():
            add(day, dbk.get("input", 0), dbk.get("output", 0), dbk.get("cached", 0), dbk.get("tokens", 0))
        for day, dbk in (entry.get("unloggedDailyByKind") or {}).items():
            add(day, dbk.get("input", 0), dbk.get("output", 0), dbk.get("cached", 0), dbk.get("tokens", 0))
    else:
        b_map = entry.get("billingTokenDailyByKind") or {}
        if b_map:
            for day, dbk in b_map.items():
                add(day, dbk.get("input", 0), dbk.get("output", 0), dbk.get("cached", 0), dbk.get("tokens", 0))
        else:
            for day, v in (entry.get("billingTokenDaily") or {}).items():
                add(day, extra=v)
    for day, agy in (entry.get("agy") or {}).items():
        prompt = agy.get("prompt", 0)
        cand = agy.get("candidate", 0)
        cached = agy.get("cached", 0)
        rem = max(0, agy.get("tokens", 0) - prompt - cand - cached)
        add(day, prompt, cand, cached, rem)
    return daily


def _cumulative(values, decimals=None):
    out = []
    acc = 0.0 if decimals is not None else 0
    for v in values:
        acc += v or 0
        out.append(round(acc, decimals) if decimals is not None else int(acc))
    return out


def _model_top_users(ctx, rng, model_key):
    """Per-user breakdown for one model from cached Caps API user rows, or None when Caps API is unavailable."""
    if caps_client.client_for(ctx) is None:
        return None
    caps = caps_usage.user_rows(ctx, rng)
    if caps is None:
        return None
    from . import credit_ledger
    ag = (ctx.settings.get("governance") or {}).get("antigravity") or {}
    prefixes = credit_ledger.credit_prefixes(ag)
    with_agy = bool((ctx.settings.get("modules") or {}).get("antigravity", True))
    pmap = caps_usage.price_map(ctx)
    ccy = caps.get("currency") or "USD"
    by_user = {}
    for email, row in (caps.get("rows") or {}).items():
        if not identity.is_person_key(email):
            continue
        user_models = caps_usage.model_entries(row, prefixes, ccy, email=email, price_map=pmap)
        if not with_agy:
            user_models = [m for m in user_models if m.get("surface") != "antigravity"]
        matched = [m for m in user_models if normalize_model_id(m["model"]) == model_key]
        if not matched:
            continue
        rec = by_user.setdefault(email, {
            "uid": uid_for(email), "email": email, "surfaces": set(),
            "requests": 0, "tokens": 0, "promptTokens": 0, "outputTokens": 0, "cachedTokens": 0,
            "cost": 0.0, "hasCost": False, "currency": ccy, "entries": [],
        })
        for m in matched:
            if m.get("surface"):
                rec["surfaces"].add(m["surface"])
            rec["requests"] += int(m.get("requests") or 0)
            rec["tokens"] += int(m.get("tokens") or 0)
            rec["promptTokens"] += int(m.get("promptTokens") or 0)
            rec["outputTokens"] += int(m.get("outputTokens") or 0)
            rec["cachedTokens"] += int(m.get("cachedTokens") or 0)
            if isinstance(m.get("cost"), (int, float)) and not isinstance(m.get("cost"), bool):
                rec["cost"] += float(m["cost"])
                rec["hasCost"] = True
            rec["entries"].append(m)
    out = []
    for rec in by_user.values():
        qb = caps_usage.summarize_quota(rec["entries"], fallback_cost=rec["cost"] if rec["hasCost"] else None)
        out.append({
            "uid": rec["uid"], "email": rec["email"], "surfaces": sorted(rec["surfaces"]),
            "requests": rec["requests"], "tokens": rec["tokens"],
            "promptTokens": rec["promptTokens"], "outputTokens": rec["outputTokens"],
            "cachedTokens": rec["cachedTokens"],
            "cost": money(rec["cost"]) if rec["hasCost"] else None,
            "currency": rec["currency"] if rec["hasCost"] else None,
            "costBasis": qb["costBasis"] if (rec["hasCost"] or qb["hasIncluded"]) else None,
            "quotaBreakdown": qb,
            **caps_usage.sum_metering(rec["entries"]),
        })
    out.sort(key=lambda r: (-(r["cost"] if r["cost"] is not None else -1.0), -r["tokens"], -r["requests"], r["email"]))
    return out[:50]


def detail(ctx):
    """GET /api/v1/models/detail: full period metrics, daily/cumulative trends and top users for one model."""
    raw = str((ctx.params or {}).get("model") or "").strip()
    key = normalize_model_id(raw)
    if not key or not config.MODEL_ID_RE.match(key):
        raise ApiError("bad_request", "Parameter 'model' must be a valid model key.")
    rng = ctx.range
    data = ctx.memo("models_usage", rng, lambda c: usage_data(c, rng))
    summary = build_usage(ctx, rng, data)
    entries = data.get("models") or {}
    entry = entries.get(key)
    item = next((m for m in (summary.get("models") or ()) if m["key"] == key), None)
    status = data["status"]
    any_tokens = bool(status["monitoring"] or status["billing"] or status["agy"] or status.get("logs"))
    estimate_mode = bool(not status["billing"] and any_tokens)
    disabled = set((ctx.settings.get("model_catalog") or {}).get("disabled_models") or ())
    if item is None:
        item_has_cost = bool(status["billing"])
        name = display_from_key(key)
        item = {
            "key": key, "name": name, "vendor": vendor_for(name),
            "enabled": key not in disabled, "isNew": False, "sources": [],
            "tokens": {"input": 0, "output": 0, "cached": 0, "total": 0} if any_tokens
            else {"input": None, "output": None, "cached": None, "total": None},
            "invocations": 0 if status["invocations"] else None,
            "errorRate": None, "otherUsage": [],
            "cost": 0.0 if item_has_cost else None, "costEstimated": estimate_mode,
            "costBasis": "billing_export" if status["billing"] else None,
            "quotaBreakdown": None,
            "share": 0.0 if item_has_cost else None, "skus": [],
        }
    has_cost = bool(status["billing"] or (estimate_mode and item.get("cost") is not None))

    daily_tok = _daily_tokens_by_kind(entry) if entry is not None else {}
    inp_vals = timeutil.fold(rng, [(d, v["input"]) for d, v in daily_tok.items()], int)
    out_vals = timeutil.fold(rng, [(d, v["output"]) for d, v in daily_tok.items()], int)
    cac_vals = timeutil.fold(rng, [(d, v["cached"]) for d, v in daily_tok.items()], int)
    tot_vals = timeutil.fold(rng, [(d, v["total"]) for d, v in daily_tok.items()], int)
    has_split = any(inp_vals) or any(out_vals) or any(cac_vals)
    token_series = ([
        timeutil.series("input", "Input tokens", inp_vals),
        timeutil.series("output", "Output tokens", out_vals),
        timeutil.series("cached", "Cached tokens", cac_vals),
    ] if (has_split or not any(tot_vals)) else [
        timeutil.series("total", "Total tokens", tot_vals),
    ])
    token_trend = timeutil.timeline(rng, token_series) if any_tokens else None
    cum_token_trend = timeutil.timeline(rng, [
        timeutil.series("cumulative_tokens", "Cumulative tokens", _cumulative(tot_vals)),
    ]) if any_tokens else None

    cost_daily = {}
    if entry is not None:
        if status["billing"]:
            cost_daily = entry["costDaily"]
        elif estimate_mode and not is_non_token_model(key):
            from . import pricing_sync
            rates_map, est_ccy, est_fx = pricing_sync.effective_token_rates(ctx)
            _, rate_info = pricing_sync.lookup_model_rate(rates_map, key, pricing_sync.model_aliases(ctx))
            caps_scale = _caps_currency_scale(entry, est_ccy, est_fx, ctx=ctx)
            _, cost_daily = _estimated_model_cost(entry, rate_info, caps_scale=caps_scale)
    cost_vals = [round(v, 4) for v in timeutil.fold(rng, list(cost_daily.items()))] if has_cost else []
    cost_trend = timeutil.timeline(rng, [
        timeutil.series("cost", "Cost", cost_vals),
    ]) if has_cost else None
    cum_cost_trend = timeutil.timeline(rng, [
        timeutil.series("cumulative_cost", "Cumulative cost", _cumulative(cost_vals, decimals=4)),
    ]) if has_cost else None

    inv_trend = None
    inv_daily = (entry.get("inv") or {}).get("daily") if entry is not None else None
    err_daily = (entry.get("inv") or {}).get("dailyErrors") if entry is not None else None
    if status["invocations"] and (inv_daily or (entry is not None and entry.get("inv"))):
        inv_vals = timeutil.fold(rng, list((inv_daily or {}).items()), int)
        err_vals = timeutil.fold(rng, list((err_daily or {}).items()), int)
        inv_trend = timeutil.timeline(rng, [
            timeutil.series("invocations", "Invocations", inv_vals),
            timeutil.series("errors", "Errors", err_vals),
        ])

    active_days_set = (
        {d for d, v in daily_tok.items() if v.get("total")}
        | {d for d, v in cost_daily.items() if v}
        | {d for d, v in (inv_daily or {}).items() if v}
    )
    active_days = len(active_days_set)
    tok_total = (item.get("tokens") or {}).get("total")
    cost_total = item.get("cost")
    has_usage = bool(
        (tok_total or 0) > 0
        or (cost_total or 0) > 0
        or (item.get("invocations") or 0) > 0
        or bool(item.get("otherUsage"))
        or bool(item.get("skus"))
    )
    top_users = _model_top_users(ctx, rng, key)
    if top_users and item.get("quotaBreakdown") is None:
        user_qbs = [u["quotaBreakdown"] for u in top_users if isinstance(u.get("quotaBreakdown"), dict)
                    and (u["quotaBreakdown"].get("hasIncluded") or u["quotaBreakdown"].get("hasOverage"))]
        if user_qbs:
            merged_qb = caps_usage.merge_quota_breakdowns(user_qbs)
            item = dict(item, quotaBreakdown=merged_qb)
            if not status["billing"] and (merged_qb["hasIncluded"] or not (entry or {}).get("factBasis")):
                item["costBasis"] = merged_qb["costBasis"]
            elif not status["billing"]:
                merged_qb["costBasis"] = item["costBasis"]    # the facts cover service accounts as well
    return {
        "model": item,
        "hasUsage": has_usage,
        "currency": summary["currency"],
        "costSource": summary["costSource"],
        "tokenSource": summary["tokenSource"],
        "range": {"start": rng.start.isoformat(), "end": rng.end.isoformat(), "granularity": rng.granularity},
        "pace": {
            "activeDays": active_days,
            "periodDays": rng.days,
            "dailyAvgTokens": int(round(tok_total / active_days)) if (tok_total and active_days) else None,
            "dailyAvgCost": money(cost_total / active_days) if (cost_total is not None and active_days) else None,
        },
        "trends": {
            "tokens": token_trend,
            "cumulativeTokens": cum_token_trend,
            "cost": cost_trend,
            "cumulativeCost": cum_cost_trend,
            "invocations": inv_trend,
        },
        "topUsers": top_users,
    }


def catalog(ctx):
    today = timeutil.today_in(ctx.tz_name)
    rng = _catalog_range(ctx, today)
    data = ctx.memo("models_usage", rng, lambda c: usage_data(c, rng))
    entries = {k: e for k, e in data["models"].items() if not _only_failed(e)}
    enabled, is_new = model_flags(ctx, sorted(entries))
    out = []
    for key, entry in sorted(entries.items()):
        first = _first_seen(entry)
        out.append({"key": key, "name": entry["name"], "vendor": vendor_for(entry["name"]),
                    "enabled": enabled.get(key, True), "isNew": is_new.get(key, False),
                    "firstSeen": first.isoformat() if first else None, "sources": sorted(entry["sources"])})
    cat = ctx.settings["model_catalog"]
    sourced = any(bool(v) for v in data["status"].values())
    return {"models": out if sourced else None,
            "autoEnableNewModels": bool(cat.get("auto_enable_new_models", True)),
            "excludedSkuPatterns": list(cat.get("excluded_sku_patterns") or [])}


_FORMER_PLATFORM_NAMES = ("vertex ai", "agent platform", "gemini enterprise agent platform", "gemini platform")


def display_service(name):
    """Cloud Billing service names as shown to people: billing rows and the Billing Catalog still carry the former
    names of Gemini Platform (_FORMER_PLATFORM_NAMES); the UI shows the current name."""
    if isinstance(name, str) and name.strip().lower() in _FORMER_PLATFORM_NAMES:
        return "Gemini Platform"
    return name
