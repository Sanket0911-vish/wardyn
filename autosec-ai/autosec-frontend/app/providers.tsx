'use client';

import dynamic from "next/dynamic";
import type { ReactNode } from "react";

const AuthProvider = dynamic(
  () => import("@/contexts/auth-context").then((m) => m.AuthProvider),
  { ssr: false },
);

const ThemeProvider = dynamic(
  () => import("@/contexts/theme-context").then((m) => m.ThemeProvider),
  { ssr: false },
);

/**
 * Wraps the entire app with client-only providers.
 * Using `ssr: false` ensures Firebase/theme code never runs during prerender.
 */
export function Providers({ children }: { children: ReactNode }) {
  return (
    <ThemeProvider>
      <AuthProvider>{children}</AuthProvider>
    </ThemeProvider>
  );
}
