"use client";

export default function GlobalError({
  error: _error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html lang="en" data-global-error>
      <body
        style={{
          background: "var(--bg-body, #0b0f1a)",
          color: "var(--text-primary, #eef2f7)",
          fontFamily: "system-ui, -apple-system, sans-serif",
          minHeight: "100dvh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          margin: 0,
        }}
      >
        <div style={{ textAlign: "center", maxWidth: 480, padding: 32 }}>
          <div
            style={{
              width: 64,
              height: 64,
              borderRadius: 16,
              background: "color-mix(in srgb, var(--danger, #ef4444) 10%, transparent)",
              border: "1px solid color-mix(in srgb, var(--danger, #ef4444) 20%, transparent)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              margin: "0 auto 24px",
              fontSize: 28,
            }}
          >
            !
          </div>
          <h2 style={{ fontSize: 20, fontWeight: 700, marginBottom: 8 }}>Something went wrong</h2>
          <p style={{ color: "var(--text-tertiary, #7c8aa0)", fontSize: 14, marginBottom: 24 }}>
            The application encountered an error. This is usually caused by a temporary issue.
          </p>
          <button
            onClick={reset}
            style={{
              background: "var(--gradient-primary, linear-gradient(135deg, #2563eb, #3b82f6))",
              color: "#fff",
              border: "none",
              borderRadius: 12,
              padding: "12px 24px",
              fontSize: 14,
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            Try again
          </button>
        </div>
      </body>
    </html>
  );
}
