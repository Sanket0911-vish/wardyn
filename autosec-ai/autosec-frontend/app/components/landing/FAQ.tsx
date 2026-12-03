"use client";

import { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { ChevronDown } from "lucide-react";
import { LandingSection, SectionHeader, Reveal } from "./Primitives";

const EASE = [0.22, 1, 0.36, 1] as const;

const FAQS = [
  {
    q: "What types of vulnerabilities can Wardyn detect?",
    a: "Wardyn runs 30+ specialized scanners covering the full OWASP Top 10 and beyond — including SQL injection, XSS, CSRF, IDOR, SSRF, SSTI, XXE, open redirects, information disclosure, and more. Our AI layer identifies complex attack chains that single scanners miss.",
  },
  {
    q: "How does Wardyn ensure high-confidence findings?",
    a: "Every finding undergoes multi-layer verification: secondary probe confirmation, response pattern analysis, behavioral signal comparison, and AI validation. Each scanner adds evidence-backed confidence scoring — findings without strong evidence are either upgraded through verification or filtered out.",
  },
  {
    q: "Do I need security expertise to use Wardyn?",
    a: "Not at all. Wardyn is designed for QA engineers and development teams with no security background. Reports include CVSS scores, plain-English descriptions, and step-by-step remediation instructions that any developer can follow.",
  },
  {
    q: "Is it safe to scan my production application?",
    a: "Wardyn is a passive DAST scanner — it only sends normal HTTP requests and never attempts exploits that could damage your application. We recommend scanning staging environments first, but our scanner is safe for production use with appropriate rate limiting.",
  },
  {
    q: "How long does a typical scan take?",
    a: "Quick scans complete in ~5 minutes. Standard scans covering all vulnerability types take ~15 minutes. Deep scans with authenticated crawling and extended analysis take ~30 minutes. All times depend on your application size.",
  },
  {
    q: "Does Wardyn send our application data to Nmap, Nuclei, Nikto, OWASP ZAP, or other open-source scanners?",
    a: "No. Wardyn orchestrates trusted open-source security engines within our secure execution environment, or within your own infrastructure for self-hosted deployments. These tools run as local scanning engines under Wardyn\u2019s control. Your application, infrastructure, credentials, and scan results are never transmitted to the maintainers or developers of these open-source projects. All scan execution, result processing, AI analysis, and reporting remain within the Wardyn platform or your own deployment environment, ensuring your security data stays under your control.",
  },
  {
    q: "Why does Wardyn use open-source security scanners?",
    a: "Open-source security tools such as Nmap, Nuclei, Nikto, OWASP ZAP, httpx, and other industry-standard engines are trusted by security professionals worldwide and are continuously improved by the global security community. Wardyn doesn\u2019t simply expose these tools. Instead, Wardyn transforms them into an enterprise security platform by orchestrating multiple security engines automatically, running scans through a unified workflow, correlating and deduplicating findings, validating vulnerabilities using AI, prioritising risks based on business impact, providing remediation guidance, generating executive and technical reports, supporting compliance reporting, integrating with CI/CD pipelines and developer workflows, and maintaining a complete security history and audit trail. Rather than replacing trusted security engines, Wardyn enhances them with enterprise-grade automation, AI-powered intelligence, collaboration, reporting, and workflow management.",
  },
  {
    q: "Can Wardyn run inside our own infrastructure?",
    a: "Yes. Wardyn is designed to support secure deployment models for organisations with strict security and compliance requirements. Depending on your deployment option, Wardyn can operate within your own infrastructure, allowing scans, credentials, and security data to remain inside your environment while still providing AI-powered analysis, orchestration, reporting, and collaboration features. This helps organisations satisfy internal security policies, regulatory requirements, and data residency needs.",
  },
  {
    q: "Can I integrate Wardyn into my CI/CD pipeline?",
    a: "Yes. Wardyn provides a REST API that works with any CI/CD platform. Trigger scans from GitHub Actions, GitLab CI, Jenkins, or any system that can make HTTP requests. Results are available as JSON, PDF, or HTML reports.",
  },
];

function FaqItem({ q, a }: { q: string; a: string }) {
  const [open, setOpen] = useState(false);

  return (
    <Reveal>
      <div
        className="rounded-2xl overflow-hidden transition-all duration-300"
        style={{
          background: open ? "rgba(255,255,255,0.04)" : "rgba(255,255,255,0.02)",
          border: open ? "1px solid rgba(37,99,235,0.2)" : "1px solid rgba(255,255,255,0.06)",
          boxShadow: open ? "0 8px 32px rgba(0,0,0,0.2)" : "none",
        }}
      >
        <button
          onClick={() => setOpen(!open)}
          className="w-full flex items-center justify-between gap-4 p-6 text-left"
          aria-expanded={open}
        >
          <span
            className="font-semibold text-[15px] font-display"
            style={{ color: "#e2e8f0", letterSpacing: "-0.01em" }}
          >
            {q}
          </span>
          <motion.div
            animate={{ rotate: open ? 180 : 0 }}
            transition={{ duration: 0.3, ease: EASE }}
            className="shrink-0"
          >
            <ChevronDown className="w-4 h-4" style={{ color: "var(--text-dim)" }} />
          </motion.div>
        </button>
        <AnimatePresence>
          {open && (
            <motion.div
              initial={{ height: 0, opacity: 0 }}
              animate={{ height: "auto", opacity: 1 }}
              exit={{ height: 0, opacity: 0 }}
              transition={{ duration: 0.3, ease: EASE }}
            >
              <p
                className="px-6 pb-6 text-[14px] leading-[1.75]"
                style={{ color: "var(--text-secondary)" }}
              >
                {a}
              </p>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </Reveal>
  );
}

export function FAQ() {
  return (
    <LandingSection id="faq">
      <SectionHeader
        label="FAQ"
        title="Frequently asked questions"
        description="Everything you need to know about Wardyn."
      />

      <div className="max-w-3xl mx-auto space-y-3">
        {FAQS.map((faq, i) => (
          <FaqItem key={i} {...faq} />
        ))}
      </div>
    </LandingSection>
  );
}
