"use client";

import { createContext, useContext, useEffect, useState, useCallback, type ReactNode } from "react";
import { useRouter } from "next/navigation";

/* ------------------------------------------------------------------ */
/*  Firebase Auth — lazy imported so the module is never loaded during */
/*  SSR / prerender. If the import fails the whole provider degrades   */
/*  gracefully instead of crashing the React tree.                     */
/* ------------------------------------------------------------------ */

type FirebaseUser = {
  uid: string;
  email: string | null;
  displayName: string | null;
  photoURL: string | null;
  getIdToken: (forceRefresh?: boolean) => Promise<string>;
};

let _auth: unknown = null;
let _firebaseReady = false;
let _firebaseFailed = false;

async function ensureFirebase() {
  if (_firebaseReady || _firebaseFailed) return _auth;
  try {
    const { getApps, initializeApp } = await import("firebase/app");
    const { getAuth } = await import("firebase/auth");

    const cfg = {
      apiKey: process.env.NEXT_PUBLIC_FIREBASE_API_KEY,
      authDomain: process.env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN,
      projectId: process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
      storageBucket: process.env.NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET,
      messagingSenderId: process.env.NEXT_PUBLIC_FIREBASE_SENDER_ID,
      appId: process.env.NEXT_PUBLIC_FIREBASE_APP_ID,
    };

    const app = getApps().length === 0 ? initializeApp(cfg) : getApps()[0];
    _auth = getAuth(app);
    _firebaseReady = true;
  } catch (e) {
    console.warn("[Wardyn] Firebase init failed:", e);
    _firebaseFailed = true;
    _auth = null;
  }
  return _auth;
}

/* ------------------------------------------------------------------ */
/*  Context                                                           */
/* ------------------------------------------------------------------ */

interface AuthCtx {
  user: FirebaseUser | null;
  loading: boolean;
  googleLoading: boolean;
  microsoftLoading: boolean;
  signInWithGoogle: (next?: string) => Promise<void>;
  signInWithMicrosoft: (next?: string) => Promise<void>;
  logout: () => Promise<void>;
  error: string | null;
}

const AuthContext = createContext<AuthCtx>({
  user: null,
  loading: true,
  googleLoading: false,
  microsoftLoading: false,
  signInWithGoogle: async () => {},
  signInWithMicrosoft: async () => {},
  logout: async () => {},
  error: null,
});

/* ------------------------------------------------------------------ */
/*  Helpers                                                           */
/* ------------------------------------------------------------------ */

async function createSession(u: FirebaseUser) {
  // Send the Firebase ID token to the backend which sets an HttpOnly
  // access_token cookie. Never set client-side session cookies — they
  // are forgeable and bypass the middleware auth guard.
  try {
    const token = await u.getIdToken();
    await fetch("/api/auth/firebase/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ id_token: token }),
    });
  } catch {
    /* best-effort */
  }
}

function safeNextPath(value?: string | null): string {
  if (!value || !value.startsWith("/") || value.startsWith("//")) return "/dashboard";
  if (value.includes("\\") || /[\r\n\t]/.test(value)) return "/dashboard";
  const path = value.split("?")[0];
  if (["/login", "/signin", "/auth"].includes(path)) return "/dashboard";
  return value;
}

function friendlyError(code: string, provider: string): string {
  if (code === "auth/popup-closed-by-user" || code === "auth/cancelled-popup-request")
    return "Sign-in was cancelled.";
  if (code === "auth/popup-blocked")
    return "Popup was blocked. Allow popups for this site and try again.";
  if (code === "auth/operation-not-allowed")
    return provider === "microsoft"
      ? "Microsoft sign-in is not configured yet. Please use Google or email login."
      : "This sign-in method is not enabled. Contact your administrator.";
  if (code === "auth/account-exists-with-different-credential")
    return "An account already exists with this email using a different sign-in method.";
  if (code === "auth/network-request-failed")
    return "Network error. Check your connection and try again.";
  if (code === "auth/too-many-requests")
    return "Too many sign-in attempts. Please wait a moment and try again.";
  return "Sign-in failed. Please try again.";
}

/* ------------------------------------------------------------------ */
/*  Provider                                                          */
/* ------------------------------------------------------------------ */

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<FirebaseUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [googleLoading, setGoogleLoading] = useState(false);
  const [microsoftLoading, setMicrosoftLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const router = useRouter();

  /* ---- mount: subscribe to auth state ---- */
  useEffect(() => {
    let unsub: (() => void) | undefined;
    let cancelled = false;

    (async () => {
      try {
        const a = await ensureFirebase();
        if (cancelled || !a) {
          setLoading(false);
          return;
        }
        const { onAuthStateChanged } = await import("firebase/auth");
        unsub = onAuthStateChanged(a as never, (u) => {
          if (cancelled) return;
          setUser(u as FirebaseUser | null);
          setLoading(false);
        });
      } catch {
        setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
      unsub?.();
    };
  }, []);

  /* ---- actions ---- */
  const signInWithGoogle = useCallback(
    async (next = "/dashboard") => {
      setError(null);
      setGoogleLoading(true);
      try {
        const a = await ensureFirebase();
        if (!a) throw new Error("Firebase not configured");
        const { GoogleAuthProvider, signInWithPopup } = await import("firebase/auth");
        const result = await signInWithPopup(a as never, new GoogleAuthProvider());
        await createSession(result.user as unknown as FirebaseUser);
        router.push(safeNextPath(next));
      } catch (e: unknown) {
        setError(friendlyError((e as { code?: string })?.code ?? "", "google"));
      } finally {
        setGoogleLoading(false);
      }
    },
    [router],
  );

  const signInWithMicrosoft = useCallback(
    async (next = "/dashboard") => {
      setError(null);
      setMicrosoftLoading(true);
      try {
        const a = await ensureFirebase();
        if (!a) throw new Error("Firebase not configured");
        const { OAuthProvider, signInWithPopup } = await import("firebase/auth");
        const result = await signInWithPopup(a as never, new OAuthProvider("microsoft.com"));
        await createSession(result.user as unknown as FirebaseUser);
        router.push(safeNextPath(next));
      } catch (e: unknown) {
        setError(friendlyError((e as { code?: string })?.code ?? "", "microsoft"));
      } finally {
        setMicrosoftLoading(false);
      }
    },
    [router],
  );

  const logout = useCallback(async () => {
    try {
      const a = await ensureFirebase();
      if (a) {
        const { signOut } = await import("firebase/auth");
        await signOut(a as never);
      }
    } catch {
      /* ignore */
    }
    try {
      await fetch("/api/auth/logout", { method: "POST", credentials: "include" });
    } catch {
      /* ignore */
    }
    window.location.href = "/login";
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        googleLoading,
        microsoftLoading,
        signInWithGoogle,
        signInWithMicrosoft,
        logout,
        error,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
