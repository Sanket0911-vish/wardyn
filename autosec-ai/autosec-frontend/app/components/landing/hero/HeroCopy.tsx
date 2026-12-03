"use client";

import Link from "next/link";
import { motion, useReducedMotion } from "framer-motion";
import { ArrowRight, ArrowUpRight, CheckCircle, Lock, Shield } from "lucide-react";

const EASE = [0.22, 1, 0.36, 1] as const;

function RevealWord({
  text,
  accent = false,
  delay = 0,
  reduced = false,
}: {
  text: string;
  accent?: boolean;
  delay?: number;
  reduced?: boolean;
}) {
  return (
    <span className="hero-word-clip">
      <motion.span
        className={accent ? "hero-word hero-word-accent" : "hero-word"}
        initial={reduced ? { opacity: 1 } : { y: "112%", opacity: 0, filter: "blur(10px)" }}
        animate={{ y: "0%", opacity: 1, filter: "blur(0px)" }}
        transition={{ duration: reduced ? 0 : 0.85, delay: reduced ? 0 : delay, ease: EASE }}
      >
        {text}
      </motion.span>
    </span>
  );
}

export function HeroCopy() {
  const reduced = Boolean(useReducedMotion());

  return (
    <div className="relative z-20">
      <motion.div
        initial={reduced ? { opacity: 1 } : { opacity: 0, y: -10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: reduced ? 0 : 0.55, ease: EASE }}
        className="hero-eyebrow"
      >
        <span className="hero-eyebrow-line" />
        <span className="hero-eyebrow-dot" />
        <span>WARDYN / DAST ENGINE · 30+ SCANNERS</span>
      </motion.div>

      <h1 className="hero-headline" aria-label="Real risks. Not noise.">
        <span className="block" aria-hidden="true">
          <RevealWord text="REAL" delay={0.12} reduced={reduced} />{" "}
          <RevealWord text="RISKS." delay={0.2} reduced={reduced} />
        </span>
        <span className="block" aria-hidden="true">
          <RevealWord text="NOT" delay={0.34} reduced={reduced} />{" "}
          <RevealWord text="NOISE." accent delay={0.42} reduced={reduced} />
        </span>
      </h1>

      <motion.p
        className="hero-description"
        initial={reduced ? { opacity: 1 } : { opacity: 0, y: 18, filter: "blur(6px)" }}
        animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
        transition={{ duration: reduced ? 0 : 0.7, delay: reduced ? 0 : 0.58, ease: EASE }}
      >
        Wardyn crawls your application, runs 30+ security scanners, and verifies every finding
        against request and response evidence. Your team gets CVSS-ranked, OWASP-mapped issues worth
        fixing.
      </motion.p>

      <motion.div
        className="hero-actions"
        initial={reduced ? { opacity: 1 } : { opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: reduced ? 0 : 0.6, delay: reduced ? 0 : 0.72, ease: EASE }}
      >
        <Link href="/login" className="hero-cta-primary" aria-label="Run a Wardyn security scan">
          <span>Run a scan</span>
          <ArrowRight className="hero-cta-arrow" aria-hidden="true" />
        </Link>
        <a href="#how-it-works" className="hero-cta-secondary">
          <span>See the workflow</span>
          <ArrowUpRight className="hero-cta-arrow" aria-hidden="true" />
        </a>
      </motion.div>

      <motion.div
        className="hero-status"
        initial={reduced ? { opacity: 1 } : { opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: reduced ? 0 : 0.55, delay: reduced ? 0 : 0.9, ease: EASE }}
      >
        <span>
          <CheckCircle aria-hidden="true" />
          Authorized targets only
        </span>
        <span className="hero-status-separator" />
        <span>
          <Lock aria-hidden="true" />
          AES-256 transport
        </span>
        <span className="hero-status-separator" />
        <span>
          <Shield aria-hidden="true" />
          GDPR ready
        </span>
      </motion.div>
    </div>
  );
}
