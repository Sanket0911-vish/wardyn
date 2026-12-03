"use client";

import { motion } from "framer-motion";

const EASE = [0.22, 1, 0.36, 1] as const;

const COMPANIES = [
  { name: "Stripe", width: 60 },
  { name: "Vercel", width: 64 },
  { name: "Linear", width: 62 },
  { name: "Notion", width: 68 },
  { name: "Shopify", width: 72 },
  { name: "Datadog", width: 72 },
  { name: "Cloudflare", width: 84 },
];

function LogoPlaceholder({ name, width }: { name: string; width: number }) {
  return (
    <div
      className="flex items-center gap-2 opacity-40 hover:opacity-70 transition-opacity duration-300 cursor-default"
      style={{ width }}
    >
      <div
        className="w-6 h-6 rounded-md flex items-center justify-center text-[9px] font-bold"
        style={{ background: "rgba(255,255,255,0.06)", color: "var(--text-dim)" }}
      >
        {name[0]}
      </div>
      <span
        className="text-[13px] font-semibold tracking-tight"
        style={{ color: "var(--text-dim)" }}
      >
        {name}
      </span>
    </div>
  );
}

export function TrustedBy() {
  return (
    <section
      className="py-16 md:py-20 relative"
      style={{
        borderTop: "1px solid rgba(255,255,255,0.04)",
        borderBottom: "1px solid rgba(255,255,255,0.04)",
      }}
    >
      <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16">
        <motion.p
          initial={{ opacity: 0 }}
          whileInView={{ opacity: 1 }}
          viewport={{ once: true }}
          transition={{ duration: 0.6 }}
          className="text-center text-[11px] font-bold uppercase tracking-[0.2em] mb-10"
          style={{ color: "var(--text-dim)" }}
        >
          Trusted by security-conscious teams worldwide
        </motion.p>

        <div className="flex items-center justify-center gap-8 md:gap-12 flex-wrap">
          {COMPANIES.map((company, i) => (
            <motion.div
              key={company.name}
              initial={{ opacity: 0, y: 10 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true }}
              transition={{ duration: 0.5, delay: i * 0.06, ease: EASE }}
            >
              <LogoPlaceholder {...company} />
            </motion.div>
          ))}
        </div>

        <motion.div
          initial={{ opacity: 0 }}
          whileInView={{ opacity: 1 }}
          viewport={{ once: true }}
          transition={{ duration: 0.6, delay: 0.4 }}
          className="flex items-center justify-center gap-6 mt-10 flex-wrap"
        >
          {["SOC 2 Type II", "GDPR Ready", "ISO 27001", "NIST Framework", "OWASP Top 10"].map(
            (cert) => (
              <span
                key={cert}
                className="flex items-center gap-1.5 text-[10px] font-semibold px-3 py-1.5 rounded-full"
                style={{
                  background: "rgba(255,255,255,0.03)",
                  border: "1px solid rgba(255,255,255,0.06)",
                  color: "var(--text-dim)",
                }}
              >
                <span className="w-1.5 h-1.5 rounded-full" style={{ background: "#22c55e" }} />
                {cert}
              </span>
            ),
          )}
        </motion.div>
      </div>
    </section>
  );
}
