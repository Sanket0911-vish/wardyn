import { NextRequest, NextResponse } from "next/server";

const PROTECTED = ["/dashboard", "/scan", "/reports"];

/**
 * Decode a JWT payload without verification (Edge-safe, no crypto libs).
 * Used only for structural checks — real verification happens on the backend.
 */
function decodeJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
    return payload;
  } catch {
    return null;
  }
}

function redirectToLogin(req: NextRequest) {
  const loginUrl = new URL("/login", req.nextUrl.origin);
  const requestedPath = `${req.nextUrl.pathname}${req.nextUrl.search}`;
  loginUrl.searchParams.set("next", requestedPath);
  return NextResponse.redirect(loginUrl);
}

export function proxy(req: NextRequest) {
  const { pathname } = req.nextUrl;
  const isProtected = PROTECTED.some((p) => pathname.startsWith(p));

  if (isProtected) {
    // Only trust the HttpOnly access_token cookie set by the backend.
    // Never trust client-set cookies like "aegis_logged_in" or "aegis_session"
    // — they are forgeable and provide zero security.
    const accessToken = req.cookies.get("access_token")?.value;
    if (!accessToken) {
      return redirectToLogin(req);
    }

    // Structural check: verify it looks like a valid JWT (3 parts, base64 payload)
    // and hasn't expired. Full signature verification happens on the backend.
    const payload = decodeJwtPayload(accessToken);
    if (!payload || typeof payload.exp !== "number" || payload.exp * 1000 < Date.now()) {
      return redirectToLogin(req);
    }
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/dashboard/:path*", "/scan/:path*", "/reports/:path*"],
};
