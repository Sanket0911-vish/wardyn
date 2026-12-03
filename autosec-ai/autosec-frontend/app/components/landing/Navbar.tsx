"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { motion } from "framer-motion";
import { ArrowRight, Menu, X } from "lucide-react";
import { WardynLogo } from "../brand/Logo";

const EASE = [0.22, 1, 0.36, 1] as const;

function NavLink({
  href,
  active,
  children,
}: {
  href: string;
  active: boolean;
  children: React.ReactNode;
}) {
  return (
    <Link href={href} className="hero-nav-link" aria-current={active ? "true" : undefined}>
      {children}
      {active && (
        <motion.span
          layoutId="landing-nav-active"
          className="hero-nav-active"
          transition={{ duration: 0.35, ease: EASE }}
        />
      )}
    </Link>
  );
}

export function Navbar() {
  const [scrolled, setScrolled] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [activeHref, setActiveHref] = useState("");

  useEffect(() => {
    const ids = ["features", "how-it-works", "pricing", "faq"];
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
        if (visible) setActiveHref(`#${visible.target.id}`);
      },
      { rootMargin: "-35% 0px -55% 0px", threshold: [0, 0.1, 0.5] },
    );
    ids.forEach((id) => {
      const element = document.getElementById(id);
      if (element) observer.observe(element);
    });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 32);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    document.body.style.overflow = mobileOpen ? "hidden" : "";
    return () => {
      document.body.style.overflow = "";
    };
  }, [mobileOpen]);

  return (
    <motion.nav
      initial={{ opacity: 1, y: -16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.6, ease: EASE }}
      className="fixed top-0 left-0 right-0 z-50"
      style={{
        background: scrolled || mobileOpen ? "rgba(2,6,23,0.92)" : "rgba(2,6,23,0.5)",
        backdropFilter: "blur(32px) saturate(150%)",
        WebkitBackdropFilter: "blur(32px) saturate(150%)",
        borderBottom:
          scrolled || mobileOpen ? "1px solid rgba(255,255,255,0.06)" : "1px solid transparent",
        boxShadow: scrolled ? "0 8px 32px rgba(0,0,0,0.3)" : "none",
        transition: "all 0.4s cubic-bezier(0.16,1,0.3,1)",
      }}
    >
      <div
        className="absolute bottom-0 left-0 right-0 h-[1px]"
        style={{
          background:
            "linear-gradient(90deg,transparent 0%,rgba(37,99,235,0.2) 35%,rgba(124,58,237,0.15) 65%,transparent 100%)",
        }}
      />

      <div className="hero-nav-utility">
        <span className="hidden sm:inline">WARDYN / DAST CONTROL PLANE</span>
        <span className="hero-nav-utility-status">
          <span className="pulse-dot pulse-dot-success !h-[5px] !w-[5px]" />
          SCANNER GRID ONLINE
        </span>
        <span className="hidden sm:inline">AUTHORIZED USE ONLY</span>
      </div>

      <div
        className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16 flex items-center justify-between"
        style={{ height: scrolled ? 60 : 68, transition: "height 0.3s cubic-bezier(0.16,1,0.3,1)" }}
      >
        <Link href="/" className="flex items-center" style={{ textDecoration: "none" }}>
          <WardynLogo variant="horizontal" size={40} showText={true} theme="dark" />
        </Link>

        <div
          className="hidden md:flex items-center gap-0.5 px-2 py-1.5 rounded-xl"
          style={{
            background: "rgba(255,255,255,0.03)",
            border: "1px solid rgba(255,255,255,0.06)",
          }}
        >
          <NavLink href="#features" active={activeHref === "#features"}>
            Features
          </NavLink>
          <NavLink href="#how-it-works" active={activeHref === "#how-it-works"}>
            How it works
          </NavLink>
          <NavLink href="#pricing" active={activeHref === "#pricing"}>
            Pricing
          </NavLink>
          <NavLink href="#faq" active={activeHref === "#faq"}>
            FAQ
          </NavLink>
        </div>

        <div className="flex items-center gap-3">
          <Link
            href="/login"
            className="hidden lg:inline-flex items-center justify-center rounded-xl font-semibold transition-all duration-200"
            style={{
              height: 44,
              padding: "0 18px",
              fontSize: 14,
              color: "rgba(255,255,255,0.75)",
              border: "1px solid rgba(255,255,255,0.12)",
              textDecoration: "none",
              letterSpacing: "0.01em",
            }}
            onMouseEnter={(e) => {
              e.currentTarget.style.background = "rgba(255,255,255,0.08)";
              e.currentTarget.style.color = "#fff";
              e.currentTarget.style.borderColor = "rgba(255,255,255,0.25)";
            }}
            onMouseLeave={(e) => {
              e.currentTarget.style.background = "transparent";
              e.currentTarget.style.color = "rgba(255,255,255,0.75)";
              e.currentTarget.style.borderColor = "rgba(255,255,255,0.12)";
            }}
          >
            Log in
          </Link>
          <Link
            href="/login"
            className="hidden sm:inline-flex items-center justify-center rounded-xl font-bold transition-all duration-200"
            style={{
              height: 46,
              padding: "0 28px",
              fontSize: 14,
              background: "linear-gradient(135deg, #3b82f6, #2563eb)",
              color: "#fff",
              textDecoration: "none",
              gap: 8,
              boxShadow: "0 4px 16px rgba(59,130,246,0.3)",
              letterSpacing: "0.01em",
            }}
            onMouseEnter={(e) => {
              e.currentTarget.style.transform = "translateY(-2px)";
              e.currentTarget.style.boxShadow = "0 8px 28px rgba(59,130,246,0.4)";
              e.currentTarget.style.background = "linear-gradient(135deg, #60a5fa, #3b82f6)";
            }}
            onMouseLeave={(e) => {
              e.currentTarget.style.transform = "translateY(0)";
              e.currentTarget.style.boxShadow = "0 4px 16px rgba(59,130,246,0.3)";
              e.currentTarget.style.background = "linear-gradient(135deg, #3b82f6, #2563eb)";
            }}
            onMouseDown={(e) => {
              e.currentTarget.style.transform = "translateY(0) scale(0.97)";
            }}
            onMouseUp={(e) => {
              e.currentTarget.style.transform = "translateY(-2px)";
            }}
          >
            Start scan
            <ArrowRight className="w-4 h-4" />
          </Link>
          <button
            onClick={() => setMobileOpen(!mobileOpen)}
            className="md:hidden p-2.5 rounded-lg transition-colors"
            style={{ color: "var(--text-secondary)" }}
            aria-label={mobileOpen ? "Close menu" : "Open menu"}
          >
            {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <motion.div
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: "auto" }}
          exit={{ opacity: 0, height: 0 }}
          className="md:hidden border-t px-6 py-6 space-y-1"
          style={{ borderColor: "rgba(255,255,255,0.05)", background: "rgba(2,6,23,0.98)" }}
        >
          {[
            { href: "#features", label: "Features" },
            { href: "#how-it-works", label: "How it works" },
            { href: "#pricing", label: "Pricing" },
            { href: "#faq", label: "FAQ" },
          ].map(({ href, label }) => (
            <Link
              key={href}
              href={href}
              onClick={() => setMobileOpen(false)}
              className="block text-[15px] font-medium py-3 px-3 rounded-lg transition-colors"
              style={{ color: "var(--text-secondary)" }}
              onMouseEnter={(e) => {
                e.currentTarget.style.background = "rgba(255,255,255,0.06)";
                e.currentTarget.style.color = "var(--text-primary)";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.background = "transparent";
                e.currentTarget.style.color = "var(--text-secondary)";
              }}
            >
              {label}
            </Link>
          ))}
          <Link
            href="/login"
            onClick={() => setMobileOpen(false)}
            className="mt-4 flex items-center justify-center gap-2 rounded-xl px-6 py-3 text-[15px] font-semibold"
            style={{
              background: "linear-gradient(135deg, #3b82f6, #2563eb)",
              color: "#fff",
              textDecoration: "none",
              boxShadow: "0 4px 16px rgba(59,130,246,0.3)",
            }}
          >
            Start scan
            <ArrowRight className="w-4 h-4" />
          </Link>
        </motion.div>
      )}
    </motion.nav>
  );
}
