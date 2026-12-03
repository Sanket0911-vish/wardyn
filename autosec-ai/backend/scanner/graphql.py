"""
Wardyn - GraphQL Security Scanner

Detects GraphQL-specific vulnerabilities:
1. Introspection exposed in production (information disclosure)
2. Query batching allowed (DoS vector)
3. Field suggestions enabled (helps attackers enumerate schema)

Probes common GraphQL endpoints: /graphql, /api/graphql, /gql, /query
"""

from __future__ import annotations

from urllib.parse import urljoin

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


GRAPHQL_PATHS = [
    "/graphql",
    "/api/graphql",
    "/gql",
    "/query",
    "/graphiql",
    "/playground",
    "/explorer",
    "/voyager",
    "/v1/graphql",
    "/v2/graphql",
    "/v3/graphql",
    "/api/gql",
    "/api/query",
    "/api/v1/graphql",
    "/api/v2/graphql",
    "/graph",
    "/graphql/console",
    "/altair",
    "/graphql-playground",
]

INTROSPECTION_QUERY = """
{
  __schema {
    types {
      name
      kind
      fields {
        name
      }
    }
  }
}
""".strip()

BATCHING_QUERY = (
    '[{"query": "{__typename}"}, {"query": "{__typename}"}, {"query": "{__typename}"}]'
)

SUGGESTION_QUERY = (
    "{ user(id: 1) { namee } }"  # intentional typo to trigger "Did you mean?"
)

# Alias attack — 100 identical operations in one request (DoS amplification)
ALIAS_ATTACK_QUERY = "{ " + " ".join(f"a{i}: __typename" for i in range(100)) + " }"

# Deep nesting query — tests depth limiting
DEEP_NESTING_QUERY = (
    "{ a { b { c { d { e { f { g { h { i { j { __typename } } } } } } } } } } }"
)


class GraphQLScanner(BaseScanner):
    name = "graphql"
    description = "GraphQL Security Scanner"

    async def _probe_introspection(self, client: httpx.AsyncClient, url: str) -> bool:
        """Check if GraphQL introspection is enabled. Returns True if exposed."""
        try:
            resp = await client.post(
                url,
                json={"query": INTROSPECTION_QUERY},
                timeout=self.config.scan_timeout,
            )
        except Exception:
            return False

        if resp is None or resp.status_code != 200:
            return False

        try:
            data = resp.json()
        except Exception:
            return False

        # Look for __schema in response
        if isinstance(data, dict) and "data" in data:
            schema = data.get("data", {}).get("__schema")
            if schema and "types" in schema:
                type_count = len(schema.get("types", []))
                self._add_finding(
                    Vulnerability(
                        name="GraphQL Introspection Enabled",
                        category="Information Disclosure",
                        severity=Severity.MEDIUM,
                        url=url,
                        method="POST",
                        payload="{ __schema { types { name } } }",
                        evidence=f"Introspection returned {type_count} types",
                        description=(
                            f"The GraphQL endpoint at {url} has introspection enabled. "
                            f"An attacker can query the full schema, including all "
                            f"types, fields, mutations, and queries. This provides "
                            f"complete visibility into the API's data model."
                        ),
                        impact=(
                            "Attackers can map the entire API surface, discover "
                            "hidden functionality, find privileged mutations, and "
                            "craft targeted attacks. Introspection should be "
                            "disabled in production."
                        ),
                        recommendation=(
                            "1. Disable introspection in production:\n"
                            "   Apollo Server: introspection: false\n"
                            "   GraphQL Yoga: maskedErrors: { isDev: false }\n"
                            "   Hasura: HASURA_GRAPHQL_ENABLE_CONSOLE=false\n"
                            "2. Add authentication to the /graphql endpoint\n"
                            "3. Use a depth-limiting middleware (graphql-depth-limit)\n"
                            "4. Consider using a production-only schema"
                        ),
                        confidence="high",
                        raw_response_snippet=self._snippet(resp.text, 500),
                    )
                )
                return True

        return False

    async def _probe_batching(self, client: httpx.AsyncClient, url: str) -> None:
        """Check if query batching is allowed."""
        try:
            resp = await client.post(
                url,
                content=BATCHING_QUERY,
                headers={"Content-Type": "application/json"},
                timeout=self.config.scan_timeout,
            )
        except Exception:
            return

        if resp is None or resp.status_code != 200:
            return

        try:
            data = resp.json()
        except Exception:
            return

        # Batching returns a JSON array
        if isinstance(data, list) and len(data) >= 2:
            self._add_finding(
                Vulnerability(
                    name="GraphQL Query Batching Enabled",
                    category="Denial of Service",
                    severity=Severity.MEDIUM,
                    url=url,
                    method="POST",
                    payload=BATCHING_QUERY,
                    evidence=f"Server returned {len(data)} batched results",
                    description=(
                        "The GraphQL endpoint accepts batched queries (array of "
                        "query objects). This can be abused for DoS by sending "
                        "thousands of queries in a single HTTP request, or to "
                        "bypass rate limiting and brute-force login attempts."
                    ),
                    impact=(
                        "Attackers can bypass per-request rate limits by batching "
                        "thousands of operations. Enables efficient brute-force "
                        "attacks on login mutations and DoS via resource exhaustion."
                    ),
                    recommendation=(
                        "1. Disable query batching unless strictly needed\n"
                        "2. If batching is required, limit the number of operations "
                        "per batch (typically 10 max)\n"
                        "3. Apply rate limiting per-operation, not per-request\n"
                        "4. Use query complexity analysis to reject expensive queries"
                    ),
                    confidence="high",
                )
            )

    async def _probe_suggestions(self, client: httpx.AsyncClient, url: str) -> None:
        """Check if field suggestions are enabled (helps attackers enumerate)."""
        try:
            resp = await client.post(
                url,
                json={"query": SUGGESTION_QUERY},
                timeout=self.config.scan_timeout,
            )
        except Exception:
            return

        if resp is None:
            return

        body = resp.text.lower()
        # Common suggestion text patterns
        if "did you mean" in body or '"name"' in body and "namee" in body:
            # Secondary: send a second malformed query to confirm
            # suggestions are consistent
            try:
                resp2 = await client.post(
                    url,
                    json={
                        "query": '{ __typ: __type(name: "Query") { fields { name } } }'
                    },
                    timeout=self.config.scan_timeout,
                )
                suggestions_confirmed = resp2 and "did you mean" in resp2.text.lower()
            except Exception:
                suggestions_confirmed = False

            self._add_finding(
                Vulnerability(
                    name="GraphQL Field Suggestions Enabled",
                    category="Information Disclosure",
                    severity=Severity.MEDIUM,
                    url=url,
                    method="POST",
                    evidence="Server returned field suggestions in error response"
                    + (
                        " [confirmed with second query]"
                        if suggestions_confirmed
                        else ""
                    ),
                    description=(
                        "The GraphQL endpoint returns field name suggestions "
                        "('Did you mean...?') in error responses. Even with "
                        "introspection disabled, attackers can enumerate the schema "
                        "by sending malformed queries and reading suggestions."
                        + (
                            " Second query confirmed consistent suggestions."
                            if suggestions_confirmed
                            else ""
                        )
                    ),
                    impact=(
                        "Schema can be enumerated field-by-field even without "
                        "introspection, making it easier for attackers to find "
                        "sensitive fields or hidden functionality."
                    ),
                    recommendation=(
                        "Disable field suggestions in production. In Apollo Server: "
                        "use formatError to strip suggestions from error messages."
                    ),
                    confidence="high",
                )
            )

    async def _probe_alias_attack(self, client: httpx.AsyncClient, url: str) -> None:
        """Check if alias-based query amplification is possible (DoS vector)."""
        try:
            resp = await client.post(
                url,
                json={"query": ALIAS_ATTACK_QUERY},
                timeout=self.config.scan_timeout,
            )
        except Exception:
            return

        if resp is None or resp.status_code != 200:
            return

        try:
            data = resp.json()
        except Exception:
            return

        # If the server returned 100 alias results without error, it's vulnerable
        result_data = data.get("data", {})
        if isinstance(result_data, dict) and len(result_data) >= 50:
            self._add_finding(
                Vulnerability(
                    name="GraphQL Alias Attack (DoS Amplification)",
                    category="Denial of Service",
                    severity=Severity.MEDIUM,
                    url=url,
                    method="POST",
                    payload=ALIAS_ATTACK_QUERY[:200] + "...",
                    evidence=f"Server returned {len(result_data)} aliased results in a single request",
                    description=(
                        "The GraphQL endpoint allows sending many aliased operations "
                        "in a single query without any complexity or alias limit. "
                        "An attacker can amplify server load by repeating expensive "
                        "operations thousands of times in one HTTP request."
                    ),
                    impact=(
                        "A single request can force the server to execute hundreds or "
                        "thousands of resolver calls, exhausting CPU/DB connections "
                        "and causing denial of service."
                    ),
                    recommendation=(
                        "1. Implement query complexity analysis (graphql-query-complexity)\n"
                        "2. Limit the number of aliases per query\n"
                        "3. Use query depth limiting (graphql-depth-limit)\n"
                        "4. Apply per-operation rate limiting"
                    ),
                    confidence="high",
                )
            )

    async def _probe_depth_limit(self, client: httpx.AsyncClient, url: str) -> None:
        """Check if deep nested queries are rejected."""
        try:
            resp = await client.post(
                url,
                json={"query": DEEP_NESTING_QUERY},
                timeout=self.config.scan_timeout,
            )
        except Exception:
            return

        if resp is None:
            return

        # If the server accepts deep nesting (200 with data, no depth error)
        if resp.status_code == 200:
            try:
                data = resp.json()
            except Exception:
                return
            body = resp.text.lower()
            if "data" in data and "depth" not in body and "too deep" not in body:
                # Secondary: send an even deeper query to confirm
                try:
                    resp2 = await client.post(
                        url,
                        json={
                            "query": "{ a1: __typename "
                            + "{ a2: __typename " * 15
                            + "}" * 15
                        },
                        timeout=self.config.scan_timeout,
                    )
                    deep_confirmed = (
                        resp2
                        and resp2.status_code == 200
                        and "depth" not in resp2.text.lower()
                    )
                except Exception:
                    deep_confirmed = False

                self._add_finding(
                    Vulnerability(
                        name="GraphQL No Query Depth Limit",
                        category="Denial of Service",
                        severity=Severity.LOW,
                        url=url,
                        method="POST",
                        payload=DEEP_NESTING_QUERY,
                        evidence="10-level deep nested query accepted without depth error"
                        + (" [15-level also accepted]" if deep_confirmed else ""),
                        description=(
                            "The GraphQL endpoint does not enforce a query depth limit. "
                            "Deeply nested queries can cause excessive resolver calls "
                            "and potential stack overflows."
                            + (
                                " Second query at 15 levels also accepted, confirming "
                                "no depth limiting."
                                if deep_confirmed
                                else ""
                            )
                        ),
                        impact="Enables DoS via deeply nested queries exhausting server resources.",
                        recommendation=(
                            "1. Install graphql-depth-limit and set max depth (typically 5-7)\n"
                            "2. Combine with complexity analysis for comprehensive protection"
                        ),
                        confidence="high",
                    )
                )

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting GraphQL scan...")

        async with self._build_client() as client:
            # Build list of URLs to probe
            base = self.crawl_result.target_url
            urls_to_probe = set()

            # Add the standard paths
            for path in GRAPHQL_PATHS:
                urls_to_probe.add(urljoin(base + "/", path.lstrip("/")))

            # Add any discovered URLs that look like GraphQL
            for url in self.crawl_result.discovered_urls:
                low = url.lower()
                if any(kw in low for kw in ("graphql", "/gql", "/query", "playground")):
                    urls_to_probe.add(url)

            for url in urls_to_probe:
                has_introspection = await self._probe_introspection(client, url)
                if has_introspection:
                    # Full suite when introspection is confirmed
                    await self._probe_batching(client, url)
                    await self._probe_suggestions(client, url)
                    await self._probe_alias_attack(client, url)
                    await self._probe_depth_limit(client, url)
                else:
                    # Still test DoS vectors even without introspection
                    await self._probe_batching(client, url)
                    await self._probe_alias_attack(client, url)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
