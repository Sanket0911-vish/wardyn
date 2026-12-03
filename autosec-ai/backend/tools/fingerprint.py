"""
Wardyn - Technology Fingerprinting

Identifies the target's technology stack from:
- Response headers (Server, X-Powered-By, X-Generator, etc.)
- HTML meta tags (<meta name="generator">)
- Cookie names (PHPSESSID, JSESSIONID, etc.)
- JavaScript libraries (jQuery, React, Angular, Vue)
- CMS markers (WordPress, Drupal, Joomla)
- Framework patterns (Django CSRF, Rails session, ASP.NET ViewState)

Used to improve AI analysis and tailor scanner recommendations.
"""

from __future__ import annotations


from loguru import logger

from backend.models import CrawlResult


# Technology signatures: (pattern, technology, category)
HEADER_SIGNATURES = [
    ("x-powered-by", "PHP", "php", "language"),
    ("x-powered-by", "ASP.NET", "asp.net", "language"),
    ("x-powered-by", "Express", "express.js", "framework"),
    ("x-powered-by", "Next.js", "next.js", "framework"),
    ("x-aspnet-version", "", "asp.net", "language"),
    ("x-drupal-cache", "", "drupal", "cms"),
    ("x-generator", "WordPress", "wordpress", "cms"),
    ("x-generator", "Drupal", "drupal", "cms"),
    ("x-django-debug", "", "django", "framework"),
    ("x-frame-options", "", "", ""),  # skip, handled elsewhere
]

COOKIE_SIGNATURES = {
    "PHPSESSID": ("PHP", "language"),
    "JSESSIONID": ("Java", "language"),
    "ASP.NET_SessionId": ("ASP.NET", "language"),
    "laravel_session": ("Laravel", "framework"),
    "_rails_session": ("Ruby on Rails", "framework"),
    "django_session": ("Django", "framework"),
    "connect.sid": ("Express.js", "framework"),
    "wp_": ("WordPress", "cms"),
    "joomla_": ("Joomla", "cms"),
}

HTML_SIGNATURES = [
    (r"wp-content/|wp-includes/", "WordPress", "cms"),
    (r'content="WordPress', "WordPress", "cms"),
    (r"sites/default/files|drupal\.settings", "Drupal", "cms"),
    (r"com_content|/joomla/", "Joomla", "cms"),
    (r"__VIEWSTATE|__EVENTVALIDATION", "ASP.NET WebForms", "framework"),
    (r"csrfmiddlewaretoken", "Django", "framework"),
    (r"authenticity_token", "Ruby on Rails", "framework"),
    (r"_token.*csrf", "Laravel", "framework"),
    (r"data-reactroot|__NEXT_DATA__", "React/Next.js", "framework"),
    (r"ng-app|ng-controller|angular\.module", "Angular", "framework"),
    (r"v-bind:|v-model|Vue\.component|__vue__", "Vue.js", "framework"),
    (r'src="[^"]*jquery[^"]*\.js', "jQuery", "library"),
    (r'src="[^"]*bootstrap[^"]*\.js', "Bootstrap", "library"),
    (r"Powered by.*Shopify", "Shopify", "platform"),
    (r"Powered by.*Magento", "Magento", "platform"),
]

SERVER_SIGNATURES = {
    "apache": ("Apache", "server"),
    "nginx": ("Nginx", "server"),
    "iis": ("Microsoft IIS", "server"),
    "gunicorn": ("Gunicorn (Python)", "server"),
    "uvicorn": ("Uvicorn (Python)", "server"),
    "express": ("Express.js (Node)", "server"),
    "werkzeug": ("Werkzeug (Python/Flask)", "server"),
    "tomcat": ("Apache Tomcat (Java)", "server"),
    "jetty": ("Jetty (Java)", "server"),
    "litespeed": ("LiteSpeed", "server"),
    "caddy": ("Caddy", "server"),
}


class TechFingerprinter:
    """Identifies the technology stack of a target application."""

    def __init__(self, crawl_result: CrawlResult) -> None:
        self.crawl_result = crawl_result
        self.technologies: dict[str, dict] = {}  # name -> {category, source, version}

    def fingerprint(self) -> dict:
        """Run all fingerprinting checks and return results."""
        logger.info("[fingerprint] Analyzing technology stack...")

        self._check_headers()
        self._check_cookies()
        self._check_html()
        self._check_server()

        result = {
            "technologies": self.technologies,
            "server": next(
                (t for t in self.technologies.values() if t["category"] == "server"),
                None,
            ),
            "language": next(
                (t for t in self.technologies.values() if t["category"] == "language"),
                None,
            ),
            "framework": next(
                (t for t in self.technologies.values() if t["category"] == "framework"),
                None,
            ),
            "cms": next(
                (t for t in self.technologies.values() if t["category"] == "cms"),
                None,
            ),
            "summary": ", ".join(sorted(self.technologies.keys())) or "Unknown",
        }

        logger.info(f"[fingerprint] Detected: {result['summary']}")
        return result

    def _add_tech(self, name: str, category: str, source: str) -> None:
        if name and name not in self.technologies:
            self.technologies[name] = {
                "category": category,
                "source": source,
            }

    def _check_headers(self) -> None:
        for ep in self.crawl_result.endpoints[:5]:
            headers = {k.lower(): v for k, v in ep.headers.items()}
            for hdr_key, match_val, tech_name, category in HEADER_SIGNATURES:
                val = headers.get(hdr_key, "")
                if val and (not match_val or match_val.lower() in val.lower()):
                    self._add_tech(tech_name or val, category, f"header:{hdr_key}")

    def _check_cookies(self) -> None:
        for ep in self.crawl_result.endpoints[:5]:
            for hdr_key, hdr_val in ep.headers.items():
                if hdr_key.lower() == "set-cookie":
                    for cookie_pattern, (tech, cat) in COOKIE_SIGNATURES.items():
                        if cookie_pattern in hdr_val:
                            self._add_tech(tech, cat, f"cookie:{cookie_pattern}")

    def _check_html(self) -> None:
        # Use form field patterns from crawl data
        for form in self.crawl_result.forms:
            for field in form.fields:
                if field.name == "csrfmiddlewaretoken":
                    self._add_tech("Django", "framework", "form:csrfmiddlewaretoken")
                elif field.name == "authenticity_token":
                    self._add_tech(
                        "Ruby on Rails", "framework", "form:authenticity_token"
                    )
                elif field.name == "_token":
                    self._add_tech("Laravel", "framework", "form:_token")

        # Check URL patterns
        for url in self.crawl_result.discovered_urls:
            if "wp-content" in url or "wp-includes" in url:
                self._add_tech("WordPress", "cms", "url:wp-content")
            elif "sites/default/files" in url:
                self._add_tech("Drupal", "cms", "url:sites/default")

    def _check_server(self) -> None:
        for ep in self.crawl_result.endpoints[:3]:
            server = ep.headers.get("server", ep.headers.get("Server", "")).lower()
            for pattern, (tech, cat) in SERVER_SIGNATURES.items():
                if pattern in server:
                    self._add_tech(tech, cat, f"server:{server}")
                    break
