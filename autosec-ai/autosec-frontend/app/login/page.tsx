'use client';

import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { motion } from "framer-motion";
import { signInWithEmailAndPassword } from "firebase/auth";
import { auth } from "@/lib/firebase";
import { useAuth } from "@/contexts/auth-context";
import {
  ArrowRight, Loader2, Eye, EyeOff, Shield, Brain,
  Activity, AlertTriangle, Zap, Lock, Globe,
  TrendingUp, Bell, Search, Radar, Server, CheckCircle, Check,
  ShieldCheck, Fingerprint, FileCheck, Sparkles
} from "lucide-react";
import { WardynLogo } from "@/app/components/brand/Logo";

const EASE = [0.22, 1, 0.36, 1] as const;

const SECURITY_BADGES = [
  { icon: Lock, label: "AES-256 Encryption" },
  { icon: ShieldCheck, label: "SOC 2 Certified" },
  { icon: FileCheck, label: "GDPR Compliant" },
  { icon: Fingerprint, label: "Zero Knowledge" },
];

function LiveMetrics() {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const interval = setInterval(() => setTick(t => t + 1), 3000);
    return () => clearInterval(interval);
  }, []);

  const metrics = [
    { label: "Security Score", value: "94", icon: Shield, color: "var(--success)" },
    { label: "Threats Blocked", value: "1,247", icon: Zap, color: "var(--info)" },
    { label: "AI Agents", value: "12", icon: Brain, color: "var(--purple)" },
    { label: "Protected Assets", value: "48", icon: Globe, color: "var(--cyan)" },
  ];

  const events = [
    { icon: Shield, label: "Threat Blocked", detail: "SQL Injection on /api/users", color: "var(--success)", time: "2s ago" },
    { icon: Brain, label: "AI Analysis", detail: "Scan complete — 0 critical", color: "var(--purple)", time: "8s ago" },
    { icon: AlertTriangle, label: "Vulnerability Found", detail: "XSS on /search endpoint", color: "var(--warning)", time: "15s ago" },
    { icon: Radar, label: "Threat Detected", detail: "Brute force attempt blocked", color: "var(--danger)", time: "22s ago" },
    { icon: Activity, label: "Scan Running", detail: "30 scanners active, 78%", color: "var(--info)", time: "30s ago" },
  ];

  const visibleEvents = events.slice(0, (tick % 5) + 1);

  return (
    <div className="relative w-full h-full flex flex-col items-center justify-center p-8 lg:p-12 overflow-hidden">
      <div className="absolute inset-0 pointer-events-none grid-bg opacity-20" />
      <div className="absolute inset-0 pointer-events-none" style={{ background: "radial-gradient(ellipse 70% 50% at 50% 40%, rgba(37,99,235,0.12), transparent)" }} />

      <div className="relative z-10 w-full max-w-lg">
        <motion.div
          initial={{ opacity: 0, y: 20, scale: 0.96 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          transition={{ duration: 0.7, delay: 0.2, ease: EASE }}
          className="rounded-xl overflow-hidden"
          style={{ background: "rgba(15,23,42,0.92)", border: "1px solid rgba(255,255,255,0.08)", boxShadow: "0 24px 64px rgba(0,0,0,0.4)" }}
        >
          <div className="flex items-center justify-between px-4 py-2" style={{ borderBottom: "1px solid rgba(255,255,255,0.06)" }}>
            <div className="flex gap-1.5">
              <span className="w-2 h-2 rounded-full" style={{ background: "var(--danger)" }} />
              <span className="w-2 h-2 rounded-full" style={{ background: "var(--warning)" }} />
              <span className="w-2 h-2 rounded-full" style={{ background: "var(--success)" }} />
            </div>
            <span className="text-[10px] font-mono" style={{ color: "var(--text-dim)" }}>wardyn-dashboard</span>
            <div className="flex gap-2">
              <Search className="w-3 h-3" style={{ color: "var(--text-dim)" }} />
              <Bell className="w-3 h-3" style={{ color: "var(--text-dim)" }} />
            </div>
          </div>

          <div className="p-5">
            <div className="grid grid-cols-2 gap-2.5 mb-4">
              {metrics.map((m, i) => (
                <motion.div
                  key={m.label}
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: 0.4 + i * 0.06, duration: 0.3 }}
                  className="rounded-lg p-3"
                  style={{ background: "rgba(255,255,255,0.03)", border: "1px solid rgba(255,255,255,0.05)" }}
                >
                  <div className="flex items-center gap-1.5 mb-1.5">
                    <m.icon className="w-3 h-3" style={{ color: m.color }} />
                    <span className="text-[9px] font-medium" style={{ color: "var(--text-dim)" }}>{m.label}</span>
                  </div>
                  <div className="text-lg font-bold font-display" style={{ color: m.color, letterSpacing: "-0.03em" }}>
                    {m.value}
                  </div>
                </motion.div>
              ))}
            </div>

            <div className="rounded-lg overflow-hidden" style={{ border: "1px solid rgba(255,255,255,0.05)" }}>
              <div className="px-3 py-2 flex items-center justify-between" style={{ background: "rgba(255,255,255,0.02)", borderBottom: "1px solid rgba(255,255,255,0.04)" }}>
                <span className="text-[10px] font-semibold" style={{ color: "var(--text-muted)" }}>Live Security Feed</span>
                <span className="text-[9px] font-mono" style={{ color: "var(--text-dim)" }}>{visibleEvents.length} events</span>
              </div>
              <div className="divide-y" style={{ borderColor: "rgba(255,255,255,0.04)" }}>
                {visibleEvents.map((event, i) => (
                  <motion.div
                    key={`${event.label}-${i}`}
                    initial={{ opacity: 0, x: -6, height: 0 }}
                    animate={{ opacity: 1, x: 0, height: "auto" }}
                    transition={{ duration: 0.25 }}
                    className="px-3 py-2 flex items-center gap-2.5"
                    style={{ borderBottom: "1px solid rgba(255,255,255,0.04)" }}
                  >
                    <div className="w-6 h-6 rounded flex items-center justify-center shrink-0" style={{ background: `color-mix(in srgb, ${event.color} 12%, transparent)` }}>
                      <event.icon className="w-3 h-3" style={{ color: event.color }} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <span className="text-[10px] font-semibold" style={{ color: "var(--text-primary)" }}>{event.label}</span>
                      <p className="text-[9px] truncate" style={{ color: "var(--text-dim)" }}>{event.detail}</p>
                    </div>
                    <span className="text-[8px] shrink-0" style={{ color: "var(--text-dim)" }}>{event.time}</span>
                  </motion.div>
                ))}
              </div>
            </div>

            <div className="mt-3 rounded-lg p-3" style={{ background: "rgba(16,185,129,0.04)", border: "1px solid rgba(16,185,129,0.1)" }}>
              <div className="flex items-center justify-between mb-1.5">
                <div className="flex items-center gap-1.5">
                  <TrendingUp className="w-3 h-3" style={{ color: "var(--success)" }} />
                  <span className="text-[10px] font-semibold" style={{ color: "var(--success)" }}>Security Score</span>
                </div>
                <span className="text-[11px] font-bold font-mono" style={{ color: "var(--success)" }}>94/100</span>
              </div>
              <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "rgba(255,255,255,0.06)" }}>
                <motion.div className="h-full rounded-full" initial={{ width: "0%" }} animate={{ width: "94%" }} transition={{ duration: 1.2, delay: 0.6, ease: EASE }} style={{ background: "linear-gradient(90deg, var(--success), var(--success-hover))" }} />
              </div>
            </div>
          </div>
        </motion.div>
      </div>
    </div>
  );
}

function Particles() {
  return (
    <div className="absolute inset-0 pointer-events-none overflow-hidden">
      {Array.from({ length: 20 }).map((_, i) => (
        <motion.div
          key={i}
          className="absolute rounded-full"
          style={{
            width: 2,
            height: 2,
            background: "rgba(96,165,250,0.3)",
            left: `${Math.random() * 100}%`,
            top: `${Math.random() * 100}%`,
          }}
          animate={{
            y: [0, -30, 0],
            opacity: [0, 0.6, 0],
          }}
          transition={{
            duration: 4 + Math.random() * 4,
            repeat: Infinity,
            delay: Math.random() * 4,
            ease: "easeInOut",
          }}
        />
      ))}
    </div>
  );
}

export default function LoginPage() {
  const router = useRouter();
  const { user, loading, signInWithGoogle, signInWithMicrosoft, googleLoading, microsoftLoading } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [emailLoading, setEmailLoading] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);

  useEffect(() => {
    if (!loading && user) {
      (async () => {
        try {
          const token = await user.getIdToken(true);
          await fetch("/api/auth/firebase/session", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "include",
            body: JSON.stringify({ id_token: token }),
          });
        } catch {
          // best-effort — session creation failure shouldn't block navigation
        }
        const params = new URLSearchParams(window.location.search);
        router.push(params.get("next") || "/dashboard");
      })();
    }
  }, [user, loading, router]);

  const handleEmailSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setEmailLoading(true);
    try {
      if (!auth) { setError("Authentication service is not configured."); setEmailLoading(false); return; }
      const result = await signInWithEmailAndPassword(auth, email, password);
      const token = await result.user.getIdToken();
      await fetch(`/api/auth/firebase/session`, {
        method: "POST", headers: { "Content-Type": "application/json" }, credentials: "include",
        body: JSON.stringify({ id_token: token }),
      });
      router.push("/dashboard");
    } catch (e: unknown) {
      const code = (e as { code?: string })?.code ?? "";
      if (code === "auth/user-not-found" || code === "auth/wrong-password" || code === "auth/invalid-credential") setError("Invalid email or password.");
      else if (code === "auth/too-many-requests") setError("Too many attempts. Please wait and try again.");
      else if (code === "auth/invalid-email") setError("Invalid email format.");
      else setError("Login failed. Please try again.");
    } finally { setEmailLoading(false); }
  };

  if (loading) {
    return <div className="min-h-screen flex items-center justify-center" style={{ background: "var(--bg-body)" }}><div className="skeleton" style={{ width: 40, height: 40, borderRadius: "50%" }} /></div>;
  }

  return (
    <div className="flex min-h-screen" style={{ background: "var(--bg-body)" }}>
      <div className="absolute inset-0 pointer-events-none overflow-hidden">
        <div className="absolute inset-0" style={{ background: "radial-gradient(ellipse 60% 40% at 30% 50%, rgba(37,99,235,0.03), transparent)" }} />
      </div>

      {/* Left: Login Panel — max 460px */}
      <div className="flex-1 flex items-center justify-center px-6 py-12 relative">
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, ease: EASE }}
          className="relative z-10 w-full"
          style={{ maxWidth: 460 }}
        >
          {/* Logo */}
          <Link href="/" className="inline-flex items-center gap-2 mb-12" style={{ textDecoration: "none" }}>
            <WardynLogo variant="horizontal" size={40} showText theme="auto" />
          </Link>

          {/* Heading */}
          <div className="mb-8">
            <h1 className="font-bold font-display mb-2" style={{ fontSize: "1.75rem", color: "var(--text-primary)", letterSpacing: "-0.03em" }}>
              Welcome back
            </h1>
            <p className="text-[14px]" style={{ color: "var(--text-muted)" }}>
              Sign in to your Wardyn workspace.
            </p>
          </div>

          {/* Login Card — glass-style */}
          <motion.div
            initial={{ opacity: 0, scale: 0.98 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.5, delay: 0.1, ease: EASE }}
            className="rounded-[18px] p-10"
            style={{
              background: "var(--bg-card)",
              border: "1px solid var(--border)",
              boxShadow: "var(--shadow-lg)",
            }}
          >
            {error && (
              <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }}
                className="mb-5 px-4 py-2.5 rounded-lg text-[12px] font-medium"
                style={{ background: "var(--danger-subtle)", border: "1px solid var(--danger-strong)", color: "var(--danger)" }}
              >
                {error}
              </motion.div>
            )}

            <form onSubmit={handleEmailSignIn} className="space-y-4">
              {/* Email */}
              <div>
                <label htmlFor="email" className="block text-[12px] font-semibold mb-1.5" style={{ color: "var(--text-secondary)" }}>Email address</label>
                <input
                  id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com" required autoComplete="email"
                  className="w-full text-[14px] outline-none transition-all duration-200"
                  style={{
                    height: 52,
                    padding: "0 16px",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-inset)",
                    border: "1px solid var(--border)",
                    color: "var(--text-primary)",
                  }}
                  onFocus={e => { e.currentTarget.style.borderColor = "var(--primary)"; e.currentTarget.style.boxShadow = "var(--shadow-ring)"; }}
                  onBlur={e => { e.currentTarget.style.borderColor = "var(--border)"; e.currentTarget.style.boxShadow = "none"; }}
                />
              </div>

              {/* Password */}
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label htmlFor="password" className="text-[12px] font-semibold" style={{ color: "var(--text-secondary)" }}>Password</label>
                  <button type="button" onClick={() => alert("Password reset not yet implemented.")}
                    className="text-[11px] font-medium transition-colors duration-200"
                    style={{ color: "var(--text-muted)", background: "none", border: "none", cursor: "pointer" }}
                    onMouseEnter={e => { e.currentTarget.style.color = "var(--primary)"; }}
                    onMouseLeave={e => { e.currentTarget.style.color = "var(--text-muted)"; }}
                  >
                    Forgot password?
                  </button>
                </div>
                <div className="relative">
                  <input
                    id="password" type={showPassword ? "text" : "password"} value={password}
                    onChange={(e) => setPassword(e.target.value)} placeholder="Enter your password"
                    required autoComplete="current-password"
                    className="w-full text-[14px] outline-none transition-all duration-200"
                    style={{
                      height: 52,
                      padding: "0 44px 0 16px",
                      borderRadius: "var(--radius-md)",
                      background: "var(--bg-inset)",
                      border: "1px solid var(--border)",
                      color: "var(--text-primary)",
                    }}
                    onFocus={e => { e.currentTarget.style.borderColor = "var(--primary)"; e.currentTarget.style.boxShadow = "var(--shadow-ring)"; }}
                    onBlur={e => { e.currentTarget.style.borderColor = "var(--border)"; e.currentTarget.style.boxShadow = "none"; }}
                  />
                  <button type="button" onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 p-1.5 rounded-lg transition-colors duration-200"
                    style={{ color: "var(--text-dim)", background: "none", border: "none", cursor: "pointer" }}
                    onMouseEnter={e => { e.currentTarget.style.color = "var(--text-secondary)"; }}
                    onMouseLeave={e => { e.currentTarget.style.color = "var(--text-dim)"; }}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {/* Remember me */}
              <label className="flex items-center gap-2.5 cursor-pointer group" style={{ padding: "2px 0" }}>
                <div className="relative flex items-center justify-center"
                  style={{
                    width: 18, height: 18,
                    borderRadius: 4,
                    border: `1.5px solid ${rememberMe ? "var(--primary)" : "var(--border-medium)"}`,
                    background: rememberMe ? "var(--primary)" : "transparent",
                    transition: "all 150ms ease",
                  }}
                >
                  {rememberMe && <Check className="w-3 h-3 text-white" />}
                  <input type="checkbox" checked={rememberMe} onChange={(e) => setRememberMe(e.target.checked)} className="sr-only" />
                </div>
                <span className="text-[12px] select-none" style={{ color: "var(--text-muted)" }}>Remember me</span>
              </label>

              {/* Submit Button */}
              <button type="submit" disabled={emailLoading}
                className="w-full flex items-center justify-center gap-2 text-[14px] font-semibold text-white transition-all duration-200"
                style={{
                  height: 52,
                  borderRadius: "var(--radius-md)",
                  background: "var(--gradient-primary)",
                  boxShadow: "var(--shadow-glow)",
                  border: "none",
                  cursor: emailLoading ? "not-allowed" : "pointer",
                }}
                onMouseEnter={e => { if (!emailLoading) { e.currentTarget.style.transform = "translateY(-1px)"; e.currentTarget.style.boxShadow = "var(--shadow-lg)"; } }}
                onMouseLeave={e => { if (!emailLoading) { e.currentTarget.style.transform = "translateY(0)"; e.currentTarget.style.boxShadow = "var(--shadow-glow)"; } }}
              >
                {emailLoading ? <><Loader2 className="w-4 h-4 animate-spin" /> Signing in...</> : <>Sign in <ArrowRight className="w-4 h-4" /></>}
              </button>

              {/* Microcopy */}
              <p className="text-[11px] text-center" style={{ color: "var(--text-dim)" }}>
                Protected with enterprise-grade encryption.
              </p>
            </form>

            {/* Divider */}
            <div className="flex items-center gap-3 my-5">
              <div className="flex-1 h-px" style={{ background: "var(--border)" }} />
              <span className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-dim)" }}>or</span>
              <div className="flex-1 h-px" style={{ background: "var(--border)" }} />
            </div>

            {/* Social Login */}
            <div className="grid grid-cols-2 gap-3">
              {[
                {
                  label: "Google", loading: googleLoading, onClick: () => signInWithGoogle(),
                  icon: <svg width="18" height="18" viewBox="0 0 24 24"><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/><path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/></svg>,
                },
                {
                  label: "Microsoft", loading: microsoftLoading, onClick: () => signInWithMicrosoft(),
                  icon: <svg width="18" height="18" viewBox="0 0 23 23"><rect x="1" y="1" width="10" height="10" fill="#f25022"/><rect x="12" y="1" width="10" height="10" fill="#7fba00"/><rect x="1" y="12" width="10" height="10" fill="#00a4ef"/><rect x="12" y="12" width="10" height="10" fill="#ffb900"/></svg>,
                },
              ].map((sso) => (
                <button key={sso.label} onClick={sso.onClick} disabled={sso.loading}
                  className="flex items-center justify-center gap-2.5 text-[13px] font-medium transition-all duration-200"
                  style={{
                    height: 48,
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-inset)",
                    border: "1px solid var(--border)",
                    color: "var(--text-secondary)",
                    cursor: sso.loading ? "not-allowed" : "pointer",
                  }}
                  onMouseEnter={e => { if (!sso.loading) { e.currentTarget.style.background = "var(--bg-card-hover)"; e.currentTarget.style.borderColor = "var(--border-medium)"; e.currentTarget.style.color = "var(--text-primary)"; } }}
                  onMouseLeave={e => { e.currentTarget.style.background = "var(--bg-inset)"; e.currentTarget.style.borderColor = "var(--border)"; e.currentTarget.style.color = "var(--text-secondary)"; }}
                >
                  {sso.loading ? <Loader2 className="w-4 h-4 animate-spin" /> : sso.icon}
                  {sso.label}
                </button>
              ))}
            </div>
          </motion.div>

          {/* Request Access */}
          <motion.p
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ delay: 0.35, duration: 0.4 }}
            className="text-center mt-8 text-[12px]" style={{ color: "var(--text-muted)" }}
          >
            Need an account?{" "}
            <button type="button" onClick={() => alert("Access request not yet implemented.")}
              className="font-semibold inline-flex items-center gap-1 transition-colors duration-200"
              style={{ color: "var(--primary)", background: "none", border: "none", cursor: "pointer" }}
              onMouseEnter={e => { e.currentTarget.style.color = "var(--primary-hover)"; }}
              onMouseLeave={e => { e.currentTarget.style.color = "var(--primary)"; }}
            >
              Request access
              <ArrowRight className="w-3 h-3" />
            </button>
          </motion.p>
        </motion.div>
      </div>

      {/* Right: Dashboard Preview */}
      <div className="hidden lg:flex lg:w-[55%] xl:w-[60%] relative flex-col overflow-hidden"
        style={{ background: "linear-gradient(135deg, #020617, #0f172a 40%, #1e293b)", borderLeft: "1px solid rgba(255,255,255,0.06)" }}
      >
        <Particles />
        <div className="flex-1 flex items-center justify-center">
          <LiveMetrics />
        </div>

        {/* Security Badges Row */}
        <motion.div
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.8, duration: 0.5 }}
          className="absolute bottom-0 left-0 right-0 flex items-center justify-center gap-6 py-4 px-6"
          style={{ background: "linear-gradient(transparent, rgba(2,6,23,0.8))" }}
        >
          {SECURITY_BADGES.map((badge, i) => (
            <motion.div
              key={badge.label}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.9 + i * 0.08, duration: 0.3 }}
              className="flex items-center gap-1.5"
            >
              <badge.icon className="w-3 h-3" style={{ color: "var(--success)" }} />
              <span className="text-[10px] font-medium whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>{badge.label}</span>
            </motion.div>
          ))}
        </motion.div>
      </div>
    </div>
  );
}
