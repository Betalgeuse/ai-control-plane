"""Automatic token prices for per-user cost estimates (Antigravity cost caps).

Administrators set cost caps as amounts (for example 1,000,000 KRW per person); they do not need to
know token prices. The price per model and direction (input / output tokens) comes from, in order:

1. billing  - what the billing account actually paid per token in the last 30 days: SUM(cost) /
              SUM(usage.amount) over the model's standard text token SKUs in the billing export
              (negotiated prices included; credits are not subtracted).
2. catalog  - the public Google Cloud price list (Cloud Billing Catalog API: Gemini Platform and Gemini API
              services) for models without billed usage.

Amounts are converted to the cap currency with the rate Google publishes in the Catalog
(pricingInfo.currencyConversionRate, USD to the requested currency). Nothing is guessed: when a source
is unavailable the affected models stay unpriced and a warning says why.
"""

from __future__ import annotations

import logging
import math
import re
import statistics
from dataclasses import dataclass, field

from .. import timeutil
from ..gcp import GcpError
from ..schema import expr
from . import models
from .base import range_params, to_float
from .billing import ai_clause, billing_fields, excluded_clause

LOG = logging.getLogger("controlplane.pricing")

CATALOG_V1 = "https://cloudbilling.googleapis.com/v1"
CATALOG_LABEL = "api:cloudbilling.services.skus"
BILLING_DAYS = 30
CACHE_SECONDS = 6 * 3600
MAX_CATALOG_PAGES = 8
# SKU variants that do not carry the standard online text price.
VARIANT_WORDS = {"batch", "flex", "priority", "offpeak", "peak", "caching", "cached", "cache", "live", "provisioned",
                 "tuning", "tuned", "audio", "image", "images", "video", "cyber", "bidi", "embedding", "embeddings",
                 "grounding", "search", "contributor", "deferred", "offline",
                 "lyria", "music", "song", "clip", "clips", "track", "tracks", "veo", "imagen", "chirp"}
CACHED_VARIANT_WORDS = VARIANT_WORDS - {"caching", "cached", "cache"} | {"storage", "hour", "hours"}
# Non-standard commitment/tier/media SKU words still excluded for modality-specific token models (TTS, Live, Image).
MODALITY_SKIP_WORDS = {"batch", "flex", "priority", "offpeak", "peak", "provisioned", "tuning", "tuned", "cyber",
                       "embedding", "embeddings", "grounding", "search", "contributor", "deferred", "offline",
                       "lyria", "music", "song", "clip", "clips", "track", "tracks", "veo", "imagen", "chirp",
                       "storage", "hour", "hours"}
MAX_USD_PER_SINGLE_TOKEN = 0.0005  # $500 / 1M tokens ceiling rejects per-clip / per-image / per-call SKUs
LONG_CONTEXT_RE = re.compile(r"(?i)(?:>|\u2265|over|above)\s*\d|long context|long input|long output")
WORD_RE = re.compile(r"[a-z0-9.]+")


def token_sku(description, service=None, unit=None, pricing_unit=None):
    """(model key, "input" | "output", product) for a standard text token SKU, else None."""
    if not description or not isinstance(description, str):
        return None
    low = description.lower()
    if set(WORD_RE.findall(low)) & VARIANT_WORDS or LONG_CONTEXT_RE.search(low):
        return None
    info = models.parse_sku(description, service)
    if not info or models.is_non_token_model(info["key"]):
        return None
    measure = models.classify_measure(description, unit, pricing_unit)
    if measure == "input_tokens":
        return info["key"], "input", info["product"]
    if measure == "output_tokens":
        return info["key"], "output", info["product"]
    return None


def cached_token_sku(description, service=None, unit=None, pricing_unit=None):
    """(model key, "cached", product) for a standard text cached-input token SKU (not cache storage), else None."""
    if not description or not isinstance(description, str):
        return None
    low = description.lower()
    if "cach" not in low or set(WORD_RE.findall(low)) & CACHED_VARIANT_WORDS or LONG_CONTEXT_RE.search(low):
        return None
    info = models.parse_sku(description, service)
    if not info or models.is_non_token_model(info["key"]):
        return None
    if models.classify_measure(description, unit, pricing_unit) != "cached_tokens":
        return None
    return info["key"], "cached", info["product"]


def _modality_rank(key, direction, words):
    """Modality preference rank (0 = primary modality of that model family) for dedicated TTS, Image and Live/Audio
    models, or None when `key` is a standard text model whose non-text SKUs should not replace its text rate."""
    if key.endswith("-tts") or "-tts-" in key:
        if direction == "output":
            return 0 if "audio" in words else 1
        return 0 if ("text" in words or "audio" not in words) else 1
    if key.endswith("-image") or "-image-" in key or "banana" in key or "mmgen" in key:
        if direction == "output":
            return 0 if "text" not in words else 1
        return 0 if "text" in words else 1
    if key.endswith("-live") or "-live-" in key or "transcribe" in key or "native-audio" in key:
        if "transcribe" in key and "translate" not in key:
            if direction == "input":
                return 0 if "audio" in words else 1
            return 0 if "text" in words else 1
        return 0 if "audio" in words else (1 if "text" in words else 2)
    return None


def model_token_sku(description, service=None, unit=None, pricing_unit=None):
    """(model key, "input" | "output", product, modality_rank) for standard text OR dedicated modality token SKUs."""
    hit = token_sku(description, service, unit, pricing_unit)
    if hit:
        return hit[0], hit[1], hit[2], 0
    if not description or not isinstance(description, str):
        return None
    low = description.lower()
    words = set(WORD_RE.findall(low))
    if "cach" in low or (words & MODALITY_SKIP_WORDS) or LONG_CONTEXT_RE.search(low):
        return None
    info = models.parse_sku(description, service)
    if not info or models.is_non_token_model(info["key"]):
        return None
    measure = models.classify_measure(description, unit, pricing_unit)
    if measure not in ("input_tokens", "output_tokens"):
        return None
    direction = "input" if measure == "input_tokens" else "output"
    mrank = _modality_rank(info["key"], direction, words)
    if mrank is None:
        return None
    return info["key"], direction, info["product"], mrank


def model_cached_token_sku(description, service=None, unit=None, pricing_unit=None):
    """(model key, "cached", product, modality_rank) for cached-input token SKUs across text and modality models."""
    hit = cached_token_sku(description, service, unit, pricing_unit)
    if hit:
        return hit[0], hit[1], hit[2], 0
    if not description or not isinstance(description, str):
        return None
    low = description.lower()
    words = set(WORD_RE.findall(low))
    if "cach" not in low or (words & MODALITY_SKIP_WORDS) or LONG_CONTEXT_RE.search(low):
        return None
    info = models.parse_sku(description, service)
    if not info or models.is_non_token_model(info["key"]):
        return None
    if models.classify_measure(description, unit, pricing_unit) != "cached_tokens":
        return None
    mrank = _modality_rank(info["key"], "cached", words)
    if mrank is None:
        return None
    return info["key"], "cached", info["product"], mrank


# ---------------------------------------------------------------------------
# Billing export: effective prices
# ---------------------------------------------------------------------------

def effective_prices(rows, ctx=None, source_label="bigquery:billing"):
    """({key: {"input": per_million, "output": per_million}}, currency, usd_rate) from billing rows
    {sku, service, unit, pricing_unit, amount, cost, currency, fx}. Prices are in the billing currency;
    usd_rate is the average USD-to-billing-currency rate of the rows (currency_conversion_rate)."""
    matched = []
    for row in rows or []:
        hit = model_token_sku(row.get("sku"), row.get("service"), row.get("unit"), row.get("pricing_unit"))
        amount = to_float(row.get("amount")) or 0.0
        cost = to_float(row.get("cost")) or 0.0
        if not hit or amount <= 0 or cost <= 0:
            continue
        matched.append((hit, row))
    from . import finops
    norm_rows, currency = finops.normalize_currency_rows(
        ctx, [r for _, r in matched], ("cost",), source_label=source_label, row_fx_field="fx")
    buckets = {}
    rates = []
    for row in norm_rows:
        hit = model_token_sku(row.get("sku"), row.get("service"), row.get("unit"), row.get("pricing_unit"))
        if not hit:
            continue
        amount = to_float(row.get("amount")) or 0.0
        cost = to_float(row.get("cost")) or 0.0
        if amount <= 0 or cost <= 0:
            continue
        key, direction, prod, mrank = hit
        rank = (1 if prod else 0, mrank)
        agg = buckets.setdefault((key, direction, rank), [0.0, 0.0])
        agg[0] += cost
        agg[1] += amount
        rate = to_float(row.get("_fx_primary")) if "_fx_primary" in row else to_float(row.get("fx"))
        if rate and math.isfinite(rate) and rate > 0:
            rates.append(rate)
    best_rank = {}
    for key, direction, rank in buckets:
        cur = best_rank.get((key, direction))
        if cur is None or rank < cur:
            best_rank[(key, direction)] = rank
    out = {}
    for (key, direction), rank in best_rank.items():
        cost, amount = buckets[(key, direction, rank)]
        out.setdefault(key, {})[direction] = cost / amount * 1e6
    return out, currency, (statistics.mean(rates) if rates else None)


def billing_price_rows(ctx, src):
    f = billing_fields(src)
    if not (f["sku"] and f["cost"] and f["amount"]):
        return []
    rate = expr("b", src.schema, "currency_conversion_rate", cast="FLOAT64") or "CAST(NULL AS FLOAT64)"
    null = "CAST(NULL AS STRING)"
    rng = timeutil.parse_range({}, ctx.tz_name, BILLING_DAYS)
    sql = ("WITH %s\nSELECT %s AS sku, %s AS service, %s AS unit, %s AS pricing_unit, SUM(IFNULL(%s, 0)) AS amount, "
           "SUM(IFNULL(%s, 0)) AS cost, %s AS currency, AVG(%s) AS fx\nFROM bil b WHERE %s AND %s\n"
           "GROUP BY sku, service, unit, pricing_unit, currency"
           % (src.cte("bil", start="start_ts"), f["sku"], f["service"] or null, f["unit"] or null,
              f["pricing_unit"] or null, f["amount"], f["cost"], f["currency"] or null, rate, ai_clause(f),
              excluded_clause(f)))
    params = range_params(rng, with_prev=False)
    params["excluded"] = ctx.excluded_patterns
    return ctx.query(sql, params, "antigravity")


# ---------------------------------------------------------------------------
# Cloud Billing Catalog: public prices
# ---------------------------------------------------------------------------

def _money(unit):
    return int((unit or {}).get("units") or 0) + ((unit or {}).get("nanos") or 0) / 1e9


money = _money


def first_positive_money(tiers):
    """First positive unitPrice in tieredRates (skips a $0 free tier without picking a volume-discount tier)."""
    for tier in tiers or []:
        val = _money((tier or {}).get("unitPrice"))
        if val > 0:
            return val
    return 0.0


def catalog_entries(skus, service=None):
    """Yields (key, direction, rank, price_per_token, conversion_rate, effective_time) for online token SKUs
    priced per token count. rank prefers own model SKUs, primary modality, and global endpoints."""
    for sku in skus or []:
        info = ((sku.get("pricingInfo") or [None])[0]) or {}
        pexpr = info.get("pricingExpression") or {}
        rate = to_float(info.get("currencyConversionRate"))
        if pexpr.get("usageUnit") != "count":
            continue
        hit = model_token_sku(sku.get("description"), service, pexpr.get("usageUnit"),
                              pexpr.get("usageUnitDescription"))
        tiers = pexpr.get("tieredRates") or []
        if not hit or not tiers:
            yield None, None, None, None, rate, info.get("effectiveTime")
            continue
        price = first_positive_money(tiers) / float(pexpr.get("baseUnitConversionFactor") or 1)
        usd_per_token = price / float(rate if rate and rate > 0 else 1.0)
        if usd_per_token <= 0 or usd_per_token > MAX_USD_PER_SINGLE_TOKEN:
            yield None, None, None, None, rate, info.get("effectiveTime")
            continue
        key, direction, prod, mrank = hit
        desc = (sku.get("description") or "").lower()
        yield (key, direction, (1 if prod else 0, mrank, 0 if "global" in desc else 1),
               price, rate, info.get("effectiveTime"))


def catalog_services(ctx):
    """Billing Catalog services that bill model tokens: the list kept by the daily price sync, discovered live
    (by display name, see pricing.catalog_services) when no sync has run yet."""
    from . import pricing_sync
    settings_mgr = getattr(getattr(ctx, "app", None), "settings", None)
    synced = (settings_mgr.pricing_state().get("catalogServices") or []) if settings_mgr is not None else []
    if synced:
        return synced
    return pricing_sync.select_model_services(pricing_sync.list_catalog_services(ctx), ctx.settings)


def catalog_prices(ctx, currency, services=None):
    """({key: {"input": per_million, "output": per_million}}, usd_rate, effective_time) in `currency`."""
    candidates = {}
    usd_rate, effective = None, None
    for svc in (services if services is not None else catalog_services(ctx)):
        service_id = svc["id"] if isinstance(svc, dict) else svc
        service_name = svc.get("name") if isinstance(svc, dict) else None
        token = None
        for _ in range(MAX_CATALOG_PAGES):
            params = {"currencyCode": currency, "pageSize": 5000}
            if token:
                params["pageToken"] = token
            data = ctx.rest("GET", "%s/services/%s/skus" % (CATALOG_V1, service_id), params=params, timeout=60)
            for key, direction, rank, price, rate, eff in catalog_entries(data.get("skus"), service=service_name):
                if usd_rate is None and rate:
                    usd_rate, effective = rate, eff
                if key and price and price > 0:
                    candidates.setdefault((key, direction), []).append((rank, price))
            token = data.get("nextPageToken")
            if not token:
                break
    out = {}
    for (key, direction), items in candidates.items():
        best = min(rank for rank, _ in items)
        out.setdefault(key, {})[direction] = statistics.median(sorted(p for r, p in items if r == best)) * 1e6
    return out, usd_rate, effective


# ---------------------------------------------------------------------------
# Combined price table
# ---------------------------------------------------------------------------

@dataclass
class PriceTable:
    currency: str
    prices: dict = field(default_factory=dict)  # key -> {"input", "output", "source"}
    fx: dict = None                              # {"from": "USD", "to": currency, "rate", "asOf"}
    counts: dict = field(default_factory=dict)   # {"billing": n, "catalog": n}
    aliases: dict = field(default_factory=dict)  # alias key -> target key

    def lookup(self, model):
        key = models.normalize_model_id(str(model or ""))
        if not key:
            return None
        if key in self.prices:
            return self.prices[key]
        target = (self.aliases or {}).get(key)
        if target and target in self.prices:
            return self.prices[target]
        best = None
        for cand in self.prices:
            if key.startswith(cand + "-") and re.match(r"^[0-9][0-9\-]*\Z", key[len(cand) + 1:]):
                if best is None or len(cand) > len(best):
                    best = cand
        return self.prices[best] if best else None


def combine(currency, billing, billing_currency, billing_usd_rate, catalog, usd_rate, effective):
    """Pure merge of both sources into a PriceTable in `currency`. Returns (table, warning or None)."""
    warning = None
    factor = None
    if billing:
        if not billing_currency or billing_currency == currency:
            factor = 1.0
        elif usd_rate:
            if billing_currency == "USD":
                factor = usd_rate
            elif billing_usd_rate:
                factor = usd_rate / billing_usd_rate
        if factor is None:
            warning = ("Billed prices are in %s and could not be converted to %s, so the public price list is "
                       "used instead." % (billing_currency, currency))
    prices = {}
    for key, entry in catalog.items():
        prices[key] = dict(entry, source="catalog")
    billed = 0
    if factor:
        for key, entry in billing.items():
            merged = dict(prices.get(key) or {})
            merged.update({d: v * factor for d, v in entry.items()})
            merged["source"] = "billing"
            prices[key] = merged
            billed += 1
    fx = None
    if usd_rate and currency != "USD":
        fx = {"from": "USD", "to": currency, "rate": round(usd_rate, 6), "asOf": effective}
    counts = {"billing": billed, "catalog": sum(1 for e in prices.values() if e["source"] == "catalog")}
    return PriceTable(currency, prices, fx, counts), warning


def synced_prices(ctx, currency):
    """(prices per 1M tokens in `currency`, usd_rate, as_of) from the daily official price sync, or None."""
    from . import pricing_sync
    settings_mgr = getattr(getattr(ctx, "app", None), "settings", None)
    synced = settings_mgr.pricing_state() if settings_mgr is not None else {}
    if not (synced.get("syncedAt") and synced.get("models")):
        return None
    if currency == "USD":
        rate, as_of = 1.0, synced.get("syncedAt")
    else:
        item = ((synced.get("fx") or {}).get("rates") or {}).get(currency) or {}
        rate, as_of = to_float(item.get("rate")), item.get("asOf")
        if not rate:
            return None
    out = {}
    for key, item in (synced.get("models") or {}).items():
        if not pricing_sync.valid_token_entry(key, item):
            continue
        # cached: prompt tokens served from the prompt cache (priced separately, for example Antigravity sessions).
        entry = {d: float(item[d]) * rate for d in ("input", "output", "cached") if to_float(item.get(d)) is not None}
        if entry:
            out[key] = entry
    return out, rate, as_of


def build_price_table(ctx, currency):
    """Billing and official list prices in `currency` ("" = billing currency). Never raises for upstream
    failures; they become warnings and the affected models stay unpriced."""
    from . import pricing_sync
    billing, billing_currency, billing_rate = {}, None, None
    src = ctx.billing_source()
    if src is not None:
        try:
            billing, billing_currency, billing_rate = effective_prices(
                billing_price_rows(ctx, src), ctx=ctx, source_label=src.label)
            ctx.add_source(src.label)
        except GcpError as err:
            ctx.warn_error(src.label, err, "Prices from the billing export")
    cap_currency = currency or billing_currency or "USD"
    catalog, usd_rate, effective = {}, None, None
    synced = synced_prices(ctx, cap_currency)
    if synced is not None:
        catalog, usd_rate, effective = synced
        ctx.add_source("pricing:official_sync")
    else:
        try:
            catalog, usd_rate, effective = catalog_prices(ctx, cap_currency)
            ctx.add_source(CATALOG_LABEL)
        except GcpError as err:
            ctx.warn_error(CATALOG_LABEL, err, "The Google Cloud price list")
    table, warning = combine(cap_currency, billing, billing_currency, billing_rate, catalog, usd_rate, effective)
    p_cfg = ((getattr(ctx, "settings", None) or {}).get("pricing")) or {}
    table.aliases = pricing_sync.model_aliases(ctx) if hasattr(ctx, "settings") else {}
    overrides = [item for item in (p_cfg.get("model_overrides") or [])
                 if models.normalize_model_id(item.get("model"))]
    ovr_factor = (1.0 if cap_currency == "USD"
                  else (float(usd_rate) if (usd_rate and math.isfinite(usd_rate) and usd_rate > 0) else None))
    if ovr_factor:
        for item in overrides:
            mkey = models.normalize_model_id(item.get("model"))
            if mkey:
                entry = {d: float(item[d]) * ovr_factor for d in ("input", "output", "cached")
                         if to_float(item.get(d)) is not None}
                if entry:
                    table.prices[mkey] = dict(entry, source="override")
    elif overrides and cap_currency != "USD":
        ctx.warn("pricing:fx", "overrides_skipped_no_fx",
                 "%d model price override(s) in USD were skipped because no USD/%s exchange rate is available."
                 % (len(overrides), cap_currency))
    if warning:
        ctx.warn("pricing:fx", "fx_unavailable", warning)
    if not table.prices:
        ctx.warn("pricing:auto", "no_prices", "No token prices could be determined from the billing export or the "
                                             "public price list, so estimated cost is unavailable.")
    return table


def price_table(ctx, currency):
    """Cached price table (6 hours per settings version and currency)."""
    return ctx.memo("token_prices", currency or "", lambda c: build_price_table(c, currency), ttl=CACHE_SECONDS)
