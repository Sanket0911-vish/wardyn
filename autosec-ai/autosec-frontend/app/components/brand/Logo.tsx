"use client";

/**
 * Wardyn Logo System — Faceted Gem Seal with Lock & W Monogram
 *
 * - Octagonal gem (deep violet outer, violet inner, lilac facet highlight)
 * - Lock-and-W-monogram icon cut into the gem centre
 * - Wordmark lockup in Syne / system fallback
 *
 * Variants:
 *   "horizontal" — icon + wordmark side by side
 *   "stacked"    — icon above wordmark
 *   "icon"       — gem mark only
 *
 * Theme:
 *   "dark"  — colour mark (always; gem is designed for dark)
 *   "light" — colour mark (works on both)
 *   "auto"  — adapts to CSS variable resolved theme
 */

import { useTheme } from "@/contexts/theme-context";

type Variant = "horizontal" | "stacked" | "icon";
type LogoTheme = "dark" | "light" | "auto";

interface WardynLogoProps {
  variant?: Variant;
  size?: number;
  showText?: boolean;
  showTagline?: boolean;
  theme?: LogoTheme;
  className?: string;
}

/* ── Brand Palette ──────────────────────────────────────────── */
const BRAND = {
  deep: "#1E1147",
  violet: "#5B3DE0",
  lilac: "#A78BFA",
  ivory: "#F3EEFF",
};

/* ── Gem Seal Mark ──────────────────────────────────────────── */
function GemMark({ size }: { size: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 240 240"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      style={{ display: "block" }}
    >
      {/* Outer octagon — deep */}
      <polygon points="60,20 180,20 220,60 220,180 180,220 60,220 20,180 20,60" fill={BRAND.deep} />
      {/* Inner octagon — violet */}
      <polygon
        points="68,34 172,34 206,68 206,172 172,206 68,206 34,172 34,68"
        fill={BRAND.violet}
      />
      {/* Top facet — lilac */}
      <polygon points="68,34 172,34 120,95" fill={BRAND.lilac} />
      {/* Corner accent — lilac */}
      <circle cx="206" cy="68" r="6" fill={BRAND.lilac} />
      {/* Lock shackle — ivory */}
      <path
        d="M97,108 L97,86 Q97,54 120,54 Q143,54 143,86 L143,108"
        fill="none"
        stroke={BRAND.ivory}
        strokeWidth="17"
        strokeLinecap="round"
      />
      {/* Lock body — ivory */}
      <rect x="82" y="100" width="76" height="64" rx="12" fill={BRAND.ivory} />
      {/* W Monogram — violet */}
      <path
        d="M90,108 L103,150 L120,124 L137,150 L150,108"
        fill="none"
        stroke={BRAND.violet}
        strokeWidth="13"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/* ── Main Logo Component ─────────────────────────────────────── */
export function WardynLogo({
  variant = "horizontal",
  size = 40,
  showText = true,
  showTagline = false,
  theme = "auto",
  className = "",
}: WardynLogoProps) {
  const { resolved } = useTheme();
  const effectiveTheme = theme === "auto" ? resolved : theme;

  const textPrimary = effectiveTheme === "dark" ? "#F3EEFF" : "#1E1147";
  const textSecondary = effectiveTheme === "dark" ? BRAND.lilac : BRAND.violet;

  /* ── Icon only ─────────────────────────────────────── */
  if (variant === "icon" || !showText) {
    return (
      <div
        className={`inline-flex items-center justify-center ${className}`}
        style={{ width: size, height: size }}
      >
        <GemMark size={size} />
      </div>
    );
  }

  /* ── Wordmark font size scales with icon ───────────── */
  const fontSize = Math.max(14, Math.round(size * 0.48));
  const gap = Math.max(10, Math.round(size * 0.28));
  const taglineSize = Math.max(9, Math.round(size * 0.25));

  /* ── Stacked ───────────────────────────────────────── */
  if (variant === "stacked") {
    return (
      <div className={`flex flex-col items-center gap-3 ${className}`}>
        <GemMark size={size} />
        <div className="text-center">
          <div
            className="font-extrabold"
            style={{
              fontFamily: "'Syne', 'Space Grotesk', var(--font-geist), system-ui, sans-serif",
              fontSize,
              letterSpacing: "1px",
              textTransform: "uppercase",
              color: textPrimary,
              lineHeight: 1,
            }}
          >
            WARDYN
          </div>
          {showTagline && (
            <div
              className="mt-1.5"
              style={{
                fontSize: taglineSize,
                letterSpacing: "2px",
                textTransform: "lowercase",
                color: textSecondary,
              }}
            >
              security testing platform
            </div>
          )}
        </div>
      </div>
    );
  }

  /* ── Horizontal (default) ──────────────────────────── */
  return (
    <div className={`inline-flex items-center ${className}`} style={{ gap }}>
      <GemMark size={size} />
      <div className="flex flex-col" style={{ gap: showTagline ? 2 : 0 }}>
        <span
          className="font-extrabold leading-none"
          style={{
            fontFamily: "'Syne', 'Space Grotesk', var(--font-geist), system-ui, sans-serif",
            fontSize,
            letterSpacing: "1px",
            textTransform: "uppercase",
            color: textPrimary,
          }}
        >
          WARDYN
        </span>
        {showTagline && (
          <span
            className="leading-none"
            style={{
              fontSize: taglineSize,
              letterSpacing: "2px",
              textTransform: "lowercase",
              color: textSecondary,
            }}
          >
            security testing platform
          </span>
        )}
      </div>
    </div>
  );
}
