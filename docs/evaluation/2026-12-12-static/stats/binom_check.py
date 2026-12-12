#!/usr/bin/env python3
"""Offline exact one-sided binomial upper bound & sample-size checker (Python stdlib only).

Computes:
- Exact one-sided Clopper-Pearson (1 - alpha) upper bound for trial errors k / n.
- Exact minimum independent zero-error trials needed to support p_upper <= target_rate.
- Exact boolean decision supports_target (verified directly at target_rate without
  floating-point rounding drift).

Statistical Scope Notice:
Exact binomial confidence bounds apply ONLY to independent and identically distributed
(i.i.d.) Bernoulli trials drawn from a fixed distribution. They cannot prove subgroup
performance parity or prospective real-world accuracy under distribution shift,
correlated/clustered samples, or retrospective selection bias.

Usage:
    python binom_check.py --baseline-errors 10 --baseline-total 100 ^
        --improvement-factor 2 --confidence 0.95 --trial-errors 0 --trial-total 60
"""

from __future__ import annotations

import argparse
import decimal
import json
import math
import sys
from decimal import Decimal
from typing import Any

EXACT_BOUNDARY_MAX_N = 2000


class ValidationError(ValueError):
    """Raised when CLI or API inputs fail strict domain validation."""

    def __init__(self, message: str, error_type: str = "invalid_input") -> None:
        self.error_type = error_type
        super().__init__(message)


def _require_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer, got {value!r}.", error_type="invalid_type")
    return value


def _to_exact_decimal(value: float | str | Decimal, name: str) -> Decimal:
    if isinstance(value, bool):
        raise ValidationError(f"{name} must be a real number, got {value!r}.", error_type="invalid_type")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, (int, float)):
        if not math.isfinite(float(value)):
            raise ValidationError(f"{name} must be finite, got {value!r}.", error_type="non_finite")
        dec = Decimal(str(value))
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValidationError(f"{name} must not be empty.", error_type="invalid_value")
        try:
            dec = Decimal(stripped)
        except decimal.InvalidOperation as exc:
            raise ValidationError(f"{name} is not a valid number: {value!r}.", error_type="invalid_value") from exc
    else:
        raise ValidationError(f"{name} must be a number or numeric string, got {value!r}.", error_type="invalid_type")

    if not dec.is_finite():
        raise ValidationError(f"{name} must be finite, got {value!r}.", error_type="non_finite")
    return dec


def _betacf(a: float, b: float, x: float) -> float:
    """Evaluate continued fraction for incomplete beta I_x(a, b) via modified Lentz method."""
    max_iter = 400
    eps = 3.0e-15
    fpmin = 1.0e-300

    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d

    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= eps:
            break
    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Compute regularized incomplete beta function I_x(a, b) for a, b > 0, x in [0, 1]."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0

    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log1p(-x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return min(1.0, max(0.0, bt * _betacf(a, b, x) / a))
    return min(1.0, max(0.0, 1.0 - bt * _betacf(b, a, 1.0 - x) / b))


def _exact_decimal_binom_cdf_le(errors: int, total: int, prob: Decimal) -> Decimal:
    """Exact high-precision P(Bin(total, prob) <= errors) for small/moderate total."""
    with decimal.localcontext() as ctx:
        ctx.prec = 80
        one = Decimal(1)
        if prob <= 0:
            return one
        if prob >= 1:
            return one if errors >= total else Decimal(0)
        q = one - prob
        # Compute via Pascal/recurrence in exact high-precision Decimal
        # term(0) = q^total, term(i) = term(i-1) * (total - i + 1) / i * (p / q)
        term = q**total
        acc = term
        ratio = prob / q
        for i in range(1, errors + 1):
            term = term * Decimal(total - i + 1) / Decimal(i) * ratio
            acc += term
        return min(one, max(Decimal(0), acc))


def binomial_cdf_le(errors: int, total: int, prob: float | Decimal) -> float:
    """Compute P(Bin(total, prob) <= errors) using regularized incomplete beta."""
    _require_int(errors, "errors")
    _require_int(total, "total")
    if total <= 0:
        raise ValidationError("total must be >= 1.", error_type="zero_or_negative_total")
    if errors < 0 or errors > total:
        raise ValidationError(
            f"errors must satisfy 0 <= errors <= total ({total}), got {errors}.",
            error_type="errors_out_of_range",
        )
    p_dec = _to_exact_decimal(prob, "prob")
    if p_dec < 0 or p_dec > 1:
        raise ValidationError(f"prob must satisfy 0 <= prob <= 1, got {prob!r}.", error_type="invalid_probability")

    if errors == total or p_dec == 0:
        return 1.0
    if p_dec == 1:
        return 0.0
    if total <= EXACT_BOUNDARY_MAX_N:
        return float(_exact_decimal_binom_cdf_le(errors, total, p_dec))
    p_float = float(p_dec)
    return regularized_incomplete_beta(float(total - errors), float(errors + 1), 1.0 - p_float)


def clopper_pearson_upper(errors: int, total: int, confidence: float | str | Decimal) -> float:
    """Compute exact one-sided (confidence) Clopper-Pearson upper bound for errors / total."""
    _require_int(errors, "errors")
    _require_int(total, "total")
    if total <= 0:
        raise ValidationError("total must be >= 1.", error_type="zero_or_negative_total")
    if errors < 0 or errors > total:
        raise ValidationError(
            f"errors must satisfy 0 <= errors <= total ({total}), got {errors}.",
            error_type="errors_out_of_range",
        )

    conf_dec = _to_exact_decimal(confidence, "confidence")
    if conf_dec <= 0 or conf_dec >= 1:
        raise ValidationError(
            f"confidence must strictly satisfy 0 < confidence < 1, got {confidence!r}.",
            error_type="invalid_confidence",
        )

    if errors == total:
        return 1.0

    with decimal.localcontext() as ctx:
        ctx.prec = 80
        alpha_dec = Decimal(1) - conf_dec
        if errors == 0:
            # Closed form: 1 - alpha^(1/n) = 1 - exp(ln(alpha) / n)
            one = Decimal(1)
            upper_dec = one - (alpha_dec.ln() / Decimal(total)).exp()
            return min(1.0, max(0.0, float(upper_dec)))
        if errors == total - 1:
            # Closed form: P(X <= n-1) = 1 - p^n = alpha  =>  p = confidence^(1/n)
            upper_dec = (conf_dec.ln() / Decimal(total)).exp()
            return min(1.0, max(0.0, float(upper_dec)))

    alpha = float(Decimal(1) - conf_dec)
    lo = 0.0
    hi = 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if mid == lo or mid == hi:
            break
        cdf = regularized_incomplete_beta(float(total - errors), float(errors + 1), 1.0 - mid)
        if cdf > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def min_zero_error_trials(
    target_rate: float | str | Decimal,
    confidence: float | str | Decimal,
) -> int | None:
    """Return smallest integer n >= 1 such that (1 - target_rate)^n <= (1 - confidence)."""
    p_dec = _to_exact_decimal(target_rate, "target_rate")
    conf_dec = _to_exact_decimal(confidence, "confidence")
    if p_dec < 0 or p_dec > 1:
        raise ValidationError(f"target_rate must be in [0, 1], got {target_rate!r}.", error_type="invalid_target_rate")
    if conf_dec <= 0 or conf_dec >= 1:
        raise ValidationError(
            f"confidence must strictly satisfy 0 < confidence < 1, got {confidence!r}.",
            error_type="invalid_confidence",
        )
    if p_dec == 0:
        return None
    if p_dec == 1:
        return 1

    with decimal.localcontext() as ctx:
        ctx.prec = 80
        alpha_dec = Decimal(1) - conf_dec
        one_minus_p = Decimal(1) - p_dec
        n_exact = alpha_dec.ln() / one_minus_p.ln()
        n_cand = max(1, int(n_exact.to_integral_value(rounding=decimal.ROUND_CEILING)))
        # Exact power verification to guard against transcendental rounding boundaries.
        while n_cand > 1 and (one_minus_p ** (n_cand - 1)) <= alpha_dec:
            n_cand -= 1
        while (one_minus_p**n_cand) > alpha_dec:
            n_cand += 1
        return n_cand


def evaluate_comparative_trial(
    *,
    baseline_errors: int,
    baseline_total: int,
    improvement_factor: float | str | Decimal,
    confidence: float | str | Decimal,
    trial_errors: int,
    trial_total: int,
) -> dict[str, Any]:
    """Validate inputs and compute comparative exact one-sided binomial regression statistics."""
    b_err = _require_int(baseline_errors, "baseline_errors")
    b_tot = _require_int(baseline_total, "baseline_total")
    t_err = _require_int(trial_errors, "trial_errors")
    t_tot = _require_int(trial_total, "trial_total")

    if b_tot <= 0:
        raise ValidationError("baseline_total must be >= 1.", error_type="zero_or_negative_total")
    if b_err < 0 or b_err > b_tot:
        raise ValidationError(
            f"baseline_errors must satisfy 0 <= baseline_errors <= baseline_total ({b_tot}), got {b_err}.",
            error_type="errors_out_of_range",
        )
    if t_tot <= 0:
        raise ValidationError("trial_total must be >= 1.", error_type="zero_or_negative_total")
    if t_err < 0 or t_err > t_tot:
        raise ValidationError(
            f"trial_errors must satisfy 0 <= trial_errors <= trial_total ({t_tot}), got {t_err}.",
            error_type="errors_out_of_range",
        )

    factor_dec = _to_exact_decimal(improvement_factor, "improvement_factor")
    if factor_dec <= 0:
        raise ValidationError(
            f"improvement_factor must be strictly > 0, got {improvement_factor!r}.",
            error_type="invalid_improvement_factor",
        )

    conf_dec = _to_exact_decimal(confidence, "confidence")
    if conf_dec <= 0 or conf_dec >= 1:
        raise ValidationError(
            f"confidence must strictly satisfy 0 < confidence < 1, got {confidence!r}.",
            error_type="invalid_confidence",
        )

    with decimal.localcontext() as ctx:
        ctx.prec = 80
        alpha_dec = Decimal(1) - conf_dec
        base_rate_dec = Decimal(b_err) / Decimal(b_tot)
        target_rate_dec = base_rate_dec / factor_dec
        if target_rate_dec > Decimal(1):
            raise ValidationError(
                "target_error_rate (baseline_rate / improvement_factor) exceeds 1.0; improvement_factor is too small for this baseline rate.",
                error_type="invalid_target_rate",
            )
        trial_rate_dec = Decimal(t_err) / Decimal(t_tot)

        if target_rate_dec == 0:
            # Bin(n, 0) puts all probability mass at 0, so P(X <= k) = 1.0 > alpha.
            p_val_dec: Decimal | None = Decimal(1)
            supports_target = False
        elif t_tot <= EXACT_BOUNDARY_MAX_N:
            p_val_dec = _exact_decimal_binom_cdf_le(t_err, t_tot, target_rate_dec)
            supports_target = p_val_dec <= alpha_dec
        else:
            p_val_float = regularized_incomplete_beta(
                float(t_tot - t_err), float(t_err + 1), float(Decimal(1) - target_rate_dec)
            )
            p_val_dec = Decimal(str(p_val_float))
            supports_target = p_val_float <= float(alpha_dec)

    upper_bound = clopper_pearson_upper(t_err, t_tot, conf_dec)
    min_zero_n = min_zero_error_trials(target_rate_dec, conf_dec)

    return {
        "schema_version": "1.0",
        "inputs": {
            "baseline_errors": b_err,
            "baseline_total": b_tot,
            "improvement_factor": float(factor_dec),
            "confidence": float(conf_dec),
            "trial_errors": t_err,
            "trial_total": t_tot,
        },
        "baseline_error_rate": float(base_rate_dec),
        "target_error_rate": float(target_rate_dec),
        "trial_error_rate": float(trial_rate_dec),
        "one_sided_upper_bound": upper_bound,
        "p_value_at_target": float(p_val_dec) if p_val_dec is not None else None,
        "min_zero_error_trials": min_zero_n,
        "supports_target": supports_target,
        "assumptions_and_scope_limits": (
            "Applies ONLY to independent and identically distributed (i.i.d.) Bernoulli trials "
            "drawn prospectively from a stationary target distribution. Clustered samples, subgroup "
            "heterogeneity, distribution shift, or retrospective selection invalidates effective n "
            "and cannot establish subgroup parity or real-world prospective accuracy."
        ),
    }


def _write_utf8_json(stream: Any, payload: dict[str, Any]) -> None:
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    encoded = serialized.encode("utf-8", errors="backslashreplace")
    buffer = getattr(stream, "buffer", None)
    if buffer is not None:
        stream.flush()
        buffer.write(encoded)
        buffer.flush()
        return
    stream.write(serialized)


def _parse_cli_int(raw: str) -> int:
    try:
        return int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected integer, got {raw!r}.") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline one-sided exact binomial bound & minimum sample-size validator."
    )
    parser.add_argument("--baseline-errors", required=True, type=_parse_cli_int, help="Baseline error count (>= 0).")
    parser.add_argument("--baseline-total", required=True, type=_parse_cli_int, help="Baseline total trials (>= 1).")
    parser.add_argument("--improvement-factor", required=True, type=str, help="Desired improvement factor (> 0).")
    parser.add_argument("--confidence", required=True, type=str, help="One-sided confidence level strictly in (0, 1).")
    parser.add_argument("--trial-errors", required=True, type=_parse_cli_int, help="Trial error count (>= 0).")
    parser.add_argument("--trial-total", required=True, type=_parse_cli_int, help="Trial total samples (>= 1).")
    args = parser.parse_args(argv)

    try:
        report = evaluate_comparative_trial(
            baseline_errors=args.baseline_errors,
            baseline_total=args.baseline_total,
            improvement_factor=args.improvement_factor,
            confidence=args.confidence,
            trial_errors=args.trial_errors,
            trial_total=args.trial_total,
        )
    except ValidationError as exc:
        _write_utf8_json(sys.stderr, {"error_type": exc.error_type, "error": str(exc)})
        return 2

    _write_utf8_json(sys.stdout, report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
