"""Tell the programme's own application from somebody else's product.

A subdomain under the programme's wildcard is in scope by the letter of the scope.
What sits behind it decides whether testing it is testing the programme.

The first pass at this used "does the canonical name leave the programme's domain"
and produced 11 third-party hosts out of 23, which is wrong in both directions:

* Azure Web Apps, Azure Front Door and CloudFront appear as foreign canonical
  names but are managed hosting for the programme's own code. Excluding them would
  have thrown away eight real targets, including the two UAT deployments.
* A SaaS product behind a branded CNAME is a genuine third party even though the
  name looks like the programme's.

So the suffix list matters, not the fact of the redirect.
"""

from __future__ import annotations

# Hosting platforms: the programme's own code on somebody's metal.
MANAGED_HOSTING = (
    "cloudfront.net",
    "azurewebsites.net",
    "azurefd.net",
    "tm-azurefd.net",
    "azure-api.net",
    "azureedge.net",
    "azurestaticapps.net",
    "cloudapp.net",
    "trafficmanager.net",
    "cloudapp.azure.com",
    "amazonaws.com",
    "elb.amazonaws.com",
    "herokuapp.com",
    "fastly.net",
    "akamaiedge.net",
    "edgekey.net",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "googleusercontent.com",
    "firebaseapp.com",
    "web.app",
)

# Products that host a feature on the programme's behalf. These are the third
# parties a programme usually excludes by name.
SAAS = (
    "curedclick.com",
    "tokywoky.com",
    "movableink.com",
    "mktomail.com",
    "salesforce.com",
    "pardot.com",
    "exacttarget.com",
    "hubspot.net",
    "hs-sites.com",
    "zendesk.com",
    "statuspage.io",
    "surveymonkey.com",
    "typeform.com",
    "recaptcha.net",
    "stripe.com",
    "braintreegateway.com",
    "paypal.com",
    "trustpilot.com",
    "bazaarvoice.com",
    "qualtrics.com",
    "optimizely.com",
    "hotjar.com",
    "segment.io",
    "onetrust.com",
    "cookielaw.org",
    "cookieyes.com",
)


def classify(host: str, canonical: str, roots: tuple[str, ...] | list[str]) -> str:
    """own | managed_hosting | saas | unresolvable.

    "own" means the canonical name is still under the programme's own domains, so
    there is nothing to think about.
    """
    host = (host or "").strip().lower().rstrip(".")
    canon = (canonical or "").strip().lower().rstrip(".")
    if not canon:
        return "unresolvable"
    if host == canon or any(canon.endswith("." + r) or canon == r for r in roots):
        return "own"
    for suffix in SAAS:
        if canon.endswith("." + suffix) or canon == suffix:
            return "saas"
    for suffix in MANAGED_HOSTING:
        if canon.endswith("." + suffix) or canon == suffix:
            return "managed_hosting"
    return "unknown_host"


def is_third_party(kind: str) -> bool:
    """Only a SaaS product counts as somebody else's. Hosting does not.

    An unresolved name is neither: nothing is known about it, so it is not testable
    and it is not a third party either -- it is simply unproven.
    """
    return kind in ("saas", "unknown_host")


def is_testable(kind: str) -> bool:
    """Own, or managed hosting for the programme's own code."""
    return kind in ("own", "managed_hosting")


def summarise(kinds: dict[str, str]) -> dict:
    from collections import Counter

    counts = Counter(kinds.values())
    return {
        "hosts": len(kinds),
        "own": counts.get("own", 0),
        "managed_hosting": counts.get("managed_hosting", 0),
        "saas": counts.get("saas", 0),
        "unknown_host": counts.get("unknown_host", 0),
        "unresolvable": counts.get("unresolvable", 0),
        "testable": sum(1 for k in kinds.values() if is_testable(k)),
    }
