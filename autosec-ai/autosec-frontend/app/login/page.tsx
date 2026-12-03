"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  browserLocalPersistence,
  browserSessionPersistence,
  confirmPasswordReset,
  createUserWithEmailAndPassword,
  sendPasswordResetEmail,
  setPersistence,
  signInWithEmailAndPassword,
  signOut,
  updateProfile,
} from "firebase/auth";
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  FileText,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import { auth } from "@/lib/firebase";
import { useAuth } from "@/contexts/auth-context";
import { WardynLogo } from "@/app/components/brand/Logo";
import { ThreatNetwork } from "@/app/components/landing/hero/ThreatNetwork";

const EASE = [0.22, 1, 0.36, 1] as const;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

type View = "signin" | "register" | "forgot" | "reset";
type ApiStatus = "checking" | "online" | "offline";
type ResetKind = "firebase" | "backend" | null;

function safeNextPath(value?: string | null): string {
  if (!value || !value.startsWith("/") || value.startsWith("//")) return "/dashboard";
  if (value.includes("\\") || /[\r\n\t]/.test(value)) return "/dashboard";
  const path = value.split("?")[0];
  if (["/login", "/signin", "/auth"].includes(path)) return "/dashboard";
  return value;
}

function currentNextPath(): string {
  if (typeof window === "undefined") return "/dashboard";
  return safeNextPath(new URLSearchParams(window.location.search).get("next"));
}

function isValidEmail(value: string): boolean {
  return EMAIL_PATTERN.test(value.trim());
}

async function responseMessage(response: Response, fallback: string): Promise<string> {
  try {
    const data = await response.json();
    if (typeof data?.detail === "string") return data.detail;
    if (typeof data?.message === "string") return data.message;
  } catch {
    try {
      const text = await response.text();
      if (text) return text.slice(0, 200);
    } catch {
      void 0;
    }
  }
  return fallback;
}

function authMessage(error: unknown, fallback: string): string {
  const code = (error as { code?: string } | null)?.code ?? "";
  if (code === "auth/invalid-email") return "Enter a valid email address.";
  if (
    code === "auth/user-not-found" ||
    code === "auth/wrong-password" ||
    code === "auth/invalid-credential"
  ) {
    return "Invalid email or password.";
  }
  if (code === "auth/too-many-requests") return "Too many attempts. Please try again later.";
  if (code === "auth/user-disabled") return "This account has been disabled.";
  if (code === "auth/network-request-failed") return "Network error. Check your connection.";
  if (code === "auth/email-already-in-use") return "An account with this email already exists.";
  if (code === "auth/weak-password") return "Use a password with at least 6 characters.";
  if (code === "auth/expired-action-code" || code === "auth/invalid-action-code") {
    return "This reset link is invalid or has expired. Request a new one.";
  }
  return fallback;
}

function RevealWord({
  text,
  accent = false,
  delay = 0,
  reduced,
}: {
  text: string;
  accent?: boolean;
  delay?: number;
  reduced: boolean;
}) {
  return (
    <span className="hero-word-clip">
      <motion.span
        className={accent ? "hero-word hero-word-accent" : "hero-word"}
        initial={reduced ? { opacity: 1 } : { y: "112%", opacity: 0, filter: "blur(10px)" }}
        animate={{ y: "0%", opacity: 1, filter: "blur(0px)" }}
        transition={{ duration: reduced ? 0 : 0.8, delay: reduced ? 0 : delay, ease: EASE }}
      >
        {text}
      </motion.span>
    </span>
  );
}

function SecurityVisual({ apiStatus, reduced }: { apiStatus: ApiStatus; reduced: boolean }) {
  const status =
    apiStatus === "online"
      ? { label: "Wardyn API available", color: "var(--success)", dot: "pulse-dot-success" }
      : apiStatus === "offline"
        ? { label: "Wardyn API unavailable", color: "var(--warning)", dot: "pulse-dot" }
        : { label: "Checking API status", color: "var(--text-muted)", dot: "pulse-dot" };

  return (
    <section className="auth-visual" aria-label="Wardyn sign in">
      <div className="hero-grid-layer" aria-hidden="true" />
      <div className="hero-glow-layer" aria-hidden="true" />
      <ThreatNetwork />

      <motion.div
        className="auth-visual-inner"
        initial={reduced ? { opacity: 1 } : { opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: reduced ? 0 : 0.5, ease: EASE }}
      >
        <Link href="/" className="auth-brand" aria-label="Wardyn home">
          <WardynLogo variant="horizontal" size={38} showText theme="dark" />
        </Link>

        <div className="auth-visual-copy">
          <motion.div
            className="hero-eyebrow"
            initial={reduced ? { opacity: 1 } : { opacity: 0, y: -10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: reduced ? 0 : 0.5, ease: EASE }}
          >
            <span className="hero-eyebrow-line" />
            <span className="hero-eyebrow-dot" />
            <span>APPLICATION SECURITY / SECURE ACCESS</span>
          </motion.div>

          <h1 className="auth-headline" aria-label="Secure your applications.">
            <span className="block" aria-hidden="true">
              <RevealWord text="SECURE YOUR" delay={0.12} reduced={reduced} />
            </span>
            <span className="block" aria-hidden="true">
              <RevealWord text="APPLICATIONS." accent delay={0.32} reduced={reduced} />
            </span>
          </h1>

          <motion.p
            className="auth-copy"
            initial={reduced ? { opacity: 1 } : { opacity: 0, y: 18, filter: "blur(6px)" }}
            animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
            transition={{ duration: reduced ? 0 : 0.7, delay: reduced ? 0 : 0.58, ease: EASE }}
          >
            Sign in to manage your security scans, review validated findings and keep your
            applications protected.
          </motion.p>

          <motion.div
            className="auth-status"
            role="status"
            initial={reduced ? { opacity: 1 } : { opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: reduced ? 0 : 0.55, delay: reduced ? 0 : 0.76, ease: EASE }}
          >
            <span className={status.dot} style={{ background: status.color }} />
            <span style={{ color: status.color }}>{status.label}</span>
            <span className="hero-status-separator" />
            <ShieldCheck aria-hidden="true" />
            <span>AUTHORIZED USE ONLY</span>
          </motion.div>
        </div>

        <motion.div
          className="auth-hud"
          initial={reduced ? { opacity: 1 } : { opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: reduced ? 0 : 0.7, delay: reduced ? 0 : 0.86, ease: EASE }}
        >
          {!reduced && <div className="auth-scanline" aria-hidden="true" />}
          <div className="hero-hud-bar">
            <span>YOUR WORKSPACE / WARDYN DAST</span>
            <span style={{ color: "#64748b" }}>SIGN IN TO CONTINUE</span>
          </div>
          <div className="auth-hud-body">
            <div className="auth-hud-row">
              <span>Scans</span>
              <strong>Run and manage security scans</strong>
            </div>
            <div className="auth-hud-row">
              <span>Findings</span>
              <strong>Review validated vulnerabilities</strong>
            </div>
            <div className="auth-hud-row">
              <span>Reports</span>
              <strong>Export and share reports</strong>
            </div>
            <div className="auth-hud-row">
              <span>Targets</span>
              <strong>Authorized applications only</strong>
            </div>
          </div>
          <span className="hero-hud-corner hero-hud-corner-tl" aria-hidden="true" />
          <span className="hero-hud-corner hero-hud-corner-tr" aria-hidden="true" />
          <span className="hero-hud-corner hero-hud-corner-bl" aria-hidden="true" />
          <span className="hero-hud-corner hero-hud-corner-br" aria-hidden="true" />
        </motion.div>

        <div className="auth-meta" aria-label="Platform capabilities">
          <span>
            <Activity aria-hidden="true" /> 30+ SCANNERS
          </span>
          <span>
            <FileText aria-hidden="true" /> CVSS 3.1
          </span>
          <span>
            <ShieldCheck aria-hidden="true" /> OWASP MAPPING
          </span>
        </div>
      </motion.div>
    </section>
  );
}

function Field({
  id,
  label,
  type,
  value,
  onChange,
  placeholder,
  autoComplete,
  icon: Icon,
  toggle,
}: {
  id: string;
  label: string;
  type: string;
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  autoComplete: string;
  icon: typeof Mail;
  toggle?: React.ReactNode;
}) {
  return (
    <div className="auth-field">
      <label htmlFor={id}>{label}</label>
      <div className="auth-input-wrap">
        <Icon className="auth-field-icon" aria-hidden="true" />
        <input
          id={id}
          name={id}
          type={type}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder={placeholder}
          autoComplete={autoComplete}
          className="auth-input"
          required
        />
        {toggle}
      </div>
    </div>
  );
}

function ProviderButton({
  label,
  icon,
  disabled,
  onClick,
}: {
  label: string;
  icon: React.ReactNode;
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button type="button" className="auth-sso" onClick={onClick} disabled={disabled}>
      {icon}
      <span>{label}</span>
    </button>
  );
}

export default function LoginPage() {
  const router = useRouter();
  const reduced = Boolean(useReducedMotion());
  const {
    user,
    loading: authLoading,
    signInWithGoogle,
    signInWithMicrosoft,
    googleLoading,
    microsoftLoading,
    error: providerError,
  } = useAuth();

  const [view, setView] = useState<View>("signin");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [apiStatus, setApiStatus] = useState<ApiStatus>("checking");
  const [resetCode, setResetCode] = useState<string | null>(null);
  const [resetKind, setResetKind] = useState<ResetKind>(null);
  const redirectTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearResetQuery = useCallback(() => {
    window.history.replaceState(null, "", window.location.pathname);
  }, []);

  const clearFields = useCallback(() => {
    setName("");
    setEmail("");
    setPassword("");
    setConfirmPassword("");
    setShowPassword(false);
    setRemember(false);
  }, []);

  const finishAuth = useCallback(
    (destination: string) => {
      if (redirectTimer.current) clearTimeout(redirectTimer.current);
      setSuccess(true);
      redirectTimer.current = setTimeout(() => router.replace(destination), reduced ? 0 : 700);
    },
    [router, reduced],
  );

  useEffect(
    () => () => {
      if (redirectTimer.current) clearTimeout(redirectTimer.current);
    },
    [],
  );

  useEffect(() => {
    let active = true;
    fetch("/api/health", { cache: "no-store" })
      .then((response) => {
        if (active) setApiStatus(response.ok ? "online" : "offline");
      })
      .catch(() => {
        if (active) setApiStatus("offline");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const oobCode = params.get("oobCode");
    const backendToken = params.get("reset");
    if (params.get("mode") === "resetPassword" && oobCode) {
      setResetCode(oobCode);
      setResetKind("firebase");
      setView("reset");
    } else if (backendToken) {
      setResetCode(backendToken);
      setResetKind("backend");
      setView("reset");
    }
  }, []);

  useEffect(() => {
    if (authLoading || !user) return;
    let active = true;

    (async () => {
      try {
        const token = await user.getIdToken();
        const response = await fetch("/api/auth/firebase/session", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "include",
          body: JSON.stringify({ id_token: token }),
        });
        if (!response.ok) throw new Error("Session exchange failed");
        if (active) finishAuth(currentNextPath());
      } catch {
        if (!active) return;
        setError("A secure session could not be created. Please sign in again.");
        try {
          if (auth) await signOut(auth);
        } catch {
          /* best effort */
        }
      }
    })();

    return () => {
      active = false;
    };
  }, [authLoading, user, finishAuth]);

  const switchView = (next: View) => {
    if (view === "reset" && next !== "reset") clearResetQuery();
    if (redirectTimer.current) clearTimeout(redirectTimer.current);
    clearFields();
    setView(next);
    setError(null);
    setNotice(null);
    setSuccess(false);
    setBusy(false);
    setResetCode(null);
    setResetKind(null);
  };

  const applyPersistence = async () => {
    if (!auth) return;
    await setPersistence(auth, remember ? browserLocalPersistence : browserSessionPersistence);
  };

  const handleSignIn = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setNotice(null);
    if (!isValidEmail(email)) {
      setError("Enter a valid email address.");
      return;
    }
    if (!auth) {
      setError("Authentication service is not configured.");
      return;
    }
    setBusy(true);
    try {
      await applyPersistence();
      await signInWithEmailAndPassword(auth, email.trim(), password);
      setPassword("");
    } catch (cause) {
      setError(authMessage(cause, "Sign-in failed. Please try again."));
      setBusy(false);
    }
  };

  const handleRegister = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setNotice(null);
    if (!isValidEmail(email)) {
      setError("Enter a valid email address.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    if (!auth) {
      setError("Authentication service is not configured.");
      return;
    }
    setBusy(true);
    try {
      await applyPersistence();
      const result = await createUserWithEmailAndPassword(auth, email.trim(), password);
      if (name.trim()) {
        try {
          await updateProfile(result.user, { displayName: name.trim() });
        } catch {
          /* display name is optional */
        }
      }
      setPassword("");
      setConfirmPassword("");
    } catch (cause) {
      setError(authMessage(cause, "Could not create your account. Please try again."));
      setBusy(false);
    }
  };

  const handleForgot = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setNotice(null);
    if (!isValidEmail(email)) {
      setError("Enter a valid email address.");
      return;
    }
    if (!auth) {
      setError("Authentication service is not configured.");
      return;
    }
    setBusy(true);
    try {
      await sendPasswordResetEmail(auth, email.trim(), {
        url: `${window.location.origin}/login`,
      });
      setNotice("If an account exists for that email, a reset link is on its way.");
    } catch (cause) {
      const code = (cause as { code?: string } | null)?.code ?? "";
      if (code === "auth/invalid-email") setError("Enter a valid email address.");
      else if (code === "auth/network-request-failed")
        setError("Network error. Check your connection and try again.");
      else setNotice("If an account exists for that email, a reset link is on its way.");
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setNotice(null);
    if (!resetCode) {
      setError("This reset link is invalid. Request a new one.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    const firebaseAuth = auth;
    if (resetKind !== "backend" && !firebaseAuth) {
      setError("Authentication service is not configured.");
      return;
    }
    setBusy(true);
    try {
      if (resetKind === "backend") {
        const response = await fetch("/api/auth/reset-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: resetCode, new_password: password }),
        });
        if (!response.ok) {
          throw new Error(
            await responseMessage(response, "Could not update your password. Request a new link."),
          );
        }
      } else {
        await confirmPasswordReset(firebaseAuth as never, resetCode, password);
      }
      clearResetQuery();
      switchView("signin");
      setNotice("Password updated. Sign in with your new password.");
    } catch (cause) {
      if (resetKind === "backend" && cause instanceof Error) setError(cause.message);
      else setError(authMessage(cause, "Could not update your password. Request a new link."));
    } finally {
      setBusy(false);
    }
  };

  const handleProvider = async (provider: "google" | "microsoft") => {
    setError(null);
    setNotice(null);
    try {
      await applyPersistence();
    } catch {
      /* provider flow still works with the default persistence */
    }
    if (provider === "google") await signInWithGoogle(currentNextPath());
    else await signInWithMicrosoft(currentNextPath());
  };

  if (authLoading) {
    return (
      <div className="landing-dark auth-boot" role="status" aria-label="Loading secure access">
        <WardynLogo variant="horizontal" size={42} showText theme="dark" />
        <div className="skeleton" style={{ width: 160, height: 3, borderRadius: 99 }} />
      </div>
    );
  }

  const displayError = error ?? providerError;
  const locked = busy || success;

  return (
    <div className="landing-dark auth-shell">
      <SecurityVisual apiStatus={apiStatus} reduced={reduced} />

      <section className="auth-panel" aria-label="Account access">
        <motion.div
          className="auth-card-frame"
          initial={reduced ? { opacity: 1 } : { opacity: 0, y: 20, scale: 0.98 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          transition={{ duration: reduced ? 0 : 0.65, delay: reduced ? 0 : 0.15, ease: EASE }}
        >
          <div className="auth-card">
            <motion.div
              initial={reduced ? { opacity: 1 } : { opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: reduced ? 0 : 0.5, delay: reduced ? 0 : 0.24, ease: EASE }}
            >
              <div className="auth-card-label">
                <KeyRound aria-hidden="true" />
                SECURE SIGN IN
              </div>
              <h2 className="auth-title">
                {view === "signin"
                  ? "Welcome back"
                  : view === "register"
                    ? "Create your account"
                    : view === "forgot"
                      ? "Reset your password"
                      : "Set a new password"}
              </h2>
              <p className="auth-subtitle">
                {view === "signin"
                  ? "Sign in to continue to your scans and findings."
                  : view === "register"
                    ? "Create an account to start scanning your applications."
                    : view === "forgot"
                      ? "Enter your email and we'll send a secure reset link."
                      : "Choose a strong password for your account."}
              </p>
            </motion.div>

            <AnimatePresence mode="wait" initial={false}>
              <motion.div
                key={view}
                initial={reduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={reduced ? { opacity: 1 } : { opacity: 0, y: -8 }}
                transition={{ duration: reduced ? 0 : 0.25, ease: EASE }}
              >
                {displayError && (
                  <div className="auth-alert auth-alert-error" role="alert">
                    <span className="auth-alert-dot" aria-hidden="true" />
                    {displayError}
                  </div>
                )}
                {notice && !displayError && (
                  <div className="auth-alert auth-alert-notice" role="status">
                    <CheckCircle2 aria-hidden="true" />
                    {notice}
                  </div>
                )}
                {success && (
                  <div className="auth-alert auth-alert-success" role="status">
                    <CheckCircle2 aria-hidden="true" />
                    Signed in. Opening your dashboard…
                  </div>
                )}

                {view === "signin" && (
                  <form onSubmit={handleSignIn} className="auth-form" noValidate>
                    <Field
                      id="email"
                      label="Email address"
                      type="email"
                      value={email}
                      onChange={setEmail}
                      placeholder="you@company.com"
                      autoComplete="email"
                      icon={Mail}
                    />
                    <Field
                      id="password"
                      label="Password"
                      type={showPassword ? "text" : "password"}
                      value={password}
                      onChange={setPassword}
                      placeholder="Enter your password"
                      autoComplete="current-password"
                      icon={Lock}
                      toggle={
                        <button
                          type="button"
                          className="auth-toggle"
                          aria-label={showPassword ? "Hide password" : "Show password"}
                          aria-pressed={showPassword}
                          onClick={() => setShowPassword((visible) => !visible)}
                        >
                          <AnimatePresence mode="wait" initial={false}>
                            <motion.span
                              key={showPassword ? "hidden" : "shown"}
                              initial={reduced ? { opacity: 1 } : { opacity: 0, scale: 0.7 }}
                              animate={{ opacity: 1, scale: 1 }}
                              exit={reduced ? { opacity: 1 } : { opacity: 0, scale: 0.7 }}
                              transition={{ duration: reduced ? 0 : 0.16 }}
                            >
                              {showPassword ? (
                                <EyeOff aria-hidden="true" />
                              ) : (
                                <Eye aria-hidden="true" />
                              )}
                            </motion.span>
                          </AnimatePresence>
                        </button>
                      }
                    />

                    <div className="auth-row">
                      <label className="auth-checkbox">
                        <input
                          type="checkbox"
                          className="auth-checkbox-input"
                          checked={remember}
                          onChange={(event) => setRemember(event.target.checked)}
                        />
                        <span className="auth-checkbox-box" aria-hidden="true">
                          {remember && <Check aria-hidden="true" />}
                        </span>
                        <span>Keep me signed in</span>
                      </label>
                      <button
                        type="button"
                        className="auth-link"
                        onClick={() => switchView("forgot")}
                      >
                        Forgot password?
                      </button>
                    </div>

                    <button type="submit" className="auth-submit" disabled={locked}>
                      {locked ? (
                        <>
                          <Loader2 className="animate-spin" aria-hidden="true" />
                          {success ? "Signed in" : "Authenticating…"}
                        </>
                      ) : (
                        <>
                          <span>Sign in to Wardyn</span>
                          <ArrowRight aria-hidden="true" />
                        </>
                      )}
                    </button>
                  </form>
                )}

                {view === "register" && (
                  <form onSubmit={handleRegister} className="auth-form" noValidate>
                    <Field
                      id="name"
                      label="Full name"
                      type="text"
                      value={name}
                      onChange={setName}
                      placeholder="Alex Morgan"
                      autoComplete="name"
                      icon={UserRound}
                    />
                    <Field
                      id="register-email"
                      label="Work email"
                      type="email"
                      value={email}
                      onChange={setEmail}
                      placeholder="you@company.com"
                      autoComplete="email"
                      icon={Mail}
                    />
                    <Field
                      id="register-password"
                      label="Password"
                      type={showPassword ? "text" : "password"}
                      value={password}
                      onChange={setPassword}
                      placeholder="At least 6 characters"
                      autoComplete="new-password"
                      icon={Lock}
                      toggle={
                        <button
                          type="button"
                          className="auth-toggle"
                          aria-label={showPassword ? "Hide password" : "Show password"}
                          aria-pressed={showPassword}
                          onClick={() => setShowPassword((visible) => !visible)}
                        >
                          {showPassword ? (
                            <EyeOff aria-hidden="true" />
                          ) : (
                            <Eye aria-hidden="true" />
                          )}
                        </button>
                      }
                    />
                    <Field
                      id="confirm-password"
                      label="Confirm password"
                      type={showPassword ? "text" : "password"}
                      value={confirmPassword}
                      onChange={setConfirmPassword}
                      placeholder="Repeat your password"
                      autoComplete="new-password"
                      icon={Lock}
                    />
                    <button type="submit" className="auth-submit" disabled={locked}>
                      {busy || success ? (
                        <>
                          <Loader2 className="animate-spin" aria-hidden="true" />
                          {success ? "Signed in" : "Creating account…"}
                        </>
                      ) : (
                        <>
                          <span>Create account</span>
                          <ArrowRight aria-hidden="true" />
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      className="auth-back"
                      onClick={() => switchView("signin")}
                    >
                      <ArrowLeft aria-hidden="true" /> Back to sign in
                    </button>
                  </form>
                )}

                {view === "forgot" && (
                  <form onSubmit={handleForgot} className="auth-form" noValidate>
                    <Field
                      id="forgot-email"
                      label="Email address"
                      type="email"
                      value={email}
                      onChange={setEmail}
                      placeholder="you@company.com"
                      autoComplete="email"
                      icon={Mail}
                    />
                    <button type="submit" className="auth-submit" disabled={busy}>
                      {busy ? (
                        <>
                          <Loader2 className="animate-spin" aria-hidden="true" />
                          Sending link…
                        </>
                      ) : (
                        <>
                          <span>Send reset link</span>
                          <ArrowRight aria-hidden="true" />
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      className="auth-back"
                      onClick={() => switchView("signin")}
                    >
                      <ArrowLeft aria-hidden="true" /> Back to sign in
                    </button>
                  </form>
                )}

                {view === "reset" && (
                  <form onSubmit={handleReset} className="auth-form">
                    <Field
                      id="reset-password"
                      label="New password"
                      type={showPassword ? "text" : "password"}
                      value={password}
                      onChange={setPassword}
                      placeholder="At least 6 characters"
                      autoComplete="new-password"
                      icon={Lock}
                      toggle={
                        <button
                          type="button"
                          className="auth-toggle"
                          aria-label={showPassword ? "Hide password" : "Show password"}
                          aria-pressed={showPassword}
                          onClick={() => setShowPassword((visible) => !visible)}
                        >
                          {showPassword ? (
                            <EyeOff aria-hidden="true" />
                          ) : (
                            <Eye aria-hidden="true" />
                          )}
                        </button>
                      }
                    />
                    <Field
                      id="reset-confirm"
                      label="Confirm new password"
                      type={showPassword ? "text" : "password"}
                      value={confirmPassword}
                      onChange={setConfirmPassword}
                      placeholder="Repeat your new password"
                      autoComplete="new-password"
                      icon={Lock}
                    />
                    <button type="submit" className="auth-submit" disabled={busy}>
                      {busy ? (
                        <>
                          <Loader2 className="animate-spin" aria-hidden="true" />
                          Updating password…
                        </>
                      ) : (
                        <>
                          <span>Update password</span>
                          <ArrowRight aria-hidden="true" />
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      className="auth-back"
                      onClick={() => switchView("signin")}
                    >
                      <ArrowLeft aria-hidden="true" /> Back to sign in
                    </button>
                  </form>
                )}

                {view === "signin" && (
                  <>
                    <div className="auth-divider">
                      <span>OR CONTINUE WITH</span>
                    </div>
                    <div className="auth-sso-grid">
                      <ProviderButton
                        label="Google"
                        disabled={googleLoading || microsoftLoading || locked}
                        onClick={() => handleProvider("google")}
                        icon={
                          <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
                            <path
                              fill="#4285F4"
                              d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z"
                            />
                            <path
                              fill="#34A853"
                              d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
                            />
                            <path
                              fill="#FBBC05"
                              d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"
                            />
                            <path
                              fill="#EA4335"
                              d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"
                            />
                          </svg>
                        }
                      />
                      <ProviderButton
                        label="Microsoft"
                        disabled={googleLoading || microsoftLoading || locked}
                        onClick={() => handleProvider("microsoft")}
                        icon={
                          <svg width="18" height="18" viewBox="0 0 23 23" aria-hidden="true">
                            <rect x="1" y="1" width="10" height="10" fill="#f25022" />
                            <rect x="12" y="1" width="10" height="10" fill="#7fba00" />
                            <rect x="1" y="12" width="10" height="10" fill="#00a4ef" />
                            <rect x="12" y="12" width="10" height="10" fill="#ffb900" />
                          </svg>
                        }
                      />
                    </div>
                  </>
                )}
              </motion.div>
            </AnimatePresence>

            <div className="auth-card-footer">
              {view === "signin" ? (
                <p>
                  New to Wardyn?{" "}
                  <button
                    type="button"
                    className="auth-link"
                    onClick={() => switchView("register")}
                  >
                    Create an account <ArrowRight aria-hidden="true" />
                  </button>
                </p>
              ) : (
                <p>
                  <Link href="/" className="auth-link">
                    <ArrowLeft aria-hidden="true" /> Back to website
                  </Link>
                </p>
              )}
            </div>
          </div>
        </motion.div>
      </section>
    </div>
  );
}
