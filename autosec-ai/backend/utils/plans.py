"""
Wardyn - Subscription Plan Tiers

Defines plan capabilities and enforces limits.
Future: hook into Stripe for real billing.
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from dataclasses import dataclass


@dataclass(frozen=True)
class PlanTier:
    name: str
    display_name: str
    price_per_month: int  # cents
    scans_per_month: int
    max_pages_per_scan: int
    max_crawl_depth: int
    allowed_policies: tuple[str, ...]
    concurrent_scans: int
    allow_auth_scanning: bool
    allow_api_access: bool
    support_level: str
    features: tuple[str, ...]


PLANS: dict[str, PlanTier] = {
    "free": PlanTier(
        name="free",
        display_name="Free",
        price_per_month=0,
        scans_per_month=5,
        max_pages_per_scan=25,
        max_crawl_depth=2,
        allowed_policies=("quick", "standard"),
        concurrent_scans=1,
        allow_auth_scanning=False,
        allow_api_access=False,
        support_level="Community",
        features=(
            "5 scans per month",
            "Up to 25 pages per scan",
            "OWASP Top 10 detection",
            "PDF + HTML reports",
        ),
    ),
    "pro": PlanTier(
        name="pro",
        display_name="Professional",
        price_per_month=4900,  # $49/mo
        scans_per_month=100,
        max_pages_per_scan=200,
        max_crawl_depth=5,
        allowed_policies=("quick", "standard", "deep"),
        concurrent_scans=3,
        allow_auth_scanning=True,
        allow_api_access=True,
        support_level="Email",
        features=(
            "100 scans per month",
            "Up to 200 pages per scan",
            "Authenticated scanning",
            "AI pentester analysis",
            "API access",
            "Priority support",
        ),
    ),
    "enterprise": PlanTier(
        name="enterprise",
        display_name="Enterprise",
        price_per_month=29900,  # $299/mo
        scans_per_month=10_000,
        max_pages_per_scan=1000,
        max_crawl_depth=10,
        allowed_policies=("quick", "standard", "deep"),
        concurrent_scans=10,
        allow_auth_scanning=True,
        allow_api_access=True,
        support_level="Dedicated",
        features=(
            "Unlimited scans",
            "Up to 1000 pages per scan",
            "All features unlocked",
            "SSO / SAML",
            "Dedicated support",
            "Custom integrations",
        ),
    ),
}


def get_plan(plan_name: str) -> PlanTier:
    """Get plan by name, defaulting to free."""
    return PLANS.get(plan_name.lower(), PLANS["free"])


def should_reset_monthly_counter(month_reset_at: datetime | None) -> bool:
    """Check if the monthly scan counter should be reset."""
    if not month_reset_at:
        return True
    now = datetime.now(timezone.utc)
    # Compare year+month
    if month_reset_at.tzinfo is None:
        month_reset_at = month_reset_at.replace(tzinfo=timezone.utc)
    return (now.year, now.month) != (month_reset_at.year, month_reset_at.month)


def check_scan_quota(user_plan: str, scans_this_month: int) -> tuple[bool, str]:
    """
    Check if user can start another scan this month.
    Returns (allowed, reason_if_denied).
    """
    plan = get_plan(user_plan)
    if scans_this_month >= plan.scans_per_month:
        return False, (
            f"Monthly scan limit reached ({scans_this_month}/"
            f"{plan.scans_per_month}). Upgrade to {('Pro' if user_plan == 'free' else 'Enterprise')} "
            f"for more scans."
        )
    return True, ""


def validate_scan_request(user_plan: str, scan_policy: str,
                          max_pages: int, max_depth: int,
                          has_auth: bool) -> tuple[bool, str]:
    """
    Validate a scan request against the user's plan limits.
    Returns (allowed, reason_if_denied).
    """
    plan = get_plan(user_plan)

    if scan_policy not in plan.allowed_policies:
        return False, (
            f"Scan policy '{scan_policy}' not available on {plan.display_name} plan. "
            f"Available: {', '.join(plan.allowed_policies)}"
        )

    if max_pages > plan.max_pages_per_scan:
        return False, (
            f"Max pages ({max_pages}) exceeds plan limit "
            f"({plan.max_pages_per_scan}) for {plan.display_name}"
        )

    if max_depth > plan.max_crawl_depth:
        return False, (
            f"Crawl depth ({max_depth}) exceeds plan limit "
            f"({plan.max_crawl_depth}) for {plan.display_name}"
        )

    if has_auth and not plan.allow_auth_scanning:
        return False, (
            f"Authenticated scanning requires Professional or Enterprise plan. "
            f"Upgrade to unlock."
        )

    return True, ""
