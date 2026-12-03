"use client";

import { useReducedMotion } from "framer-motion";

const LABELS = [
  "AUTHORIZED TARGETS",
  "30+ SECURITY SCANNERS",
  "SECONDARY AI VERIFICATION",
  "REQUEST / RESPONSE EVIDENCE",
  "CVSS + OWASP MAPPING",
  "NO INVENTED FINDINGS",
];

export function HeroTelemetry() {
  const reduced = Boolean(useReducedMotion());

  return (
    <div className="hero-telemetry" aria-label="Wardyn assessment capabilities">
      <div
        className={reduced ? "hero-telemetry-inner" : "hero-telemetry-inner hero-telemetry-marquee"}
      >
        {[0, 1].map((copy) => (
          <div key={copy} className="hero-telemetry-group" aria-hidden={copy === 1}>
            {LABELS.map((label) => (
              <span key={`${copy}-${label}`}>
                <i aria-hidden="true" />
                {label}
              </span>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}
