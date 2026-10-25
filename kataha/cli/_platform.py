"""Build a platform adapter with whatever credentials are on disk.

Bugcrowd scope needs a session cookie and the HackerOne API needs a token, so the
CLI carries one place where both are read. Keeping it central means a new command
cannot quietly forget one of them and behave as an anonymous client.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from kataha.adapters.platforms import build
from kataha.core.errors import ConfigError

COOKIE_FILE = "bugcrowd_session.json"
TOKEN_FILES = {
    "intigriti": "intigriti_session.json",
    "yeswehack": "yeswehack_session.json",
}
# The key inside each token file. Intigriti's PAT is stored as "value" because it
# was originally mistaken for a cookie; YesWeHack's is an access_token.
TOKEN_KEYS = {"intigriti": "value", "yeswehack": "access_token"}


def build_platform(platform: str, config: str = "config.toml", **overrides):
    kwargs: dict[str, object] = {}
    if platform == "hackerone":
        try:
            cfg = tomllib.load(open(config, "rb"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError("cannot read " + config + ": " + str(exc)) from None
        kwargs["username"] = cfg.get("username", "")
        kwargs["token"] = cfg.get("token", "")
    elif platform == "bugcrowd":
        path = Path(COOKIE_FILE)
        if not path.exists():
            raise ConfigError(
                "bugcrowd needs a session cookie; put one in " + COOKIE_FILE
            )
        cookies = json.loads(path.read_text(encoding="utf-8"))
        kwargs["cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    elif platform in TOKEN_FILES:
        path = Path(TOKEN_FILES[platform])
        if not path.exists():
            raise ConfigError(
                platform + " needs a token; put one in " + TOKEN_FILES[platform]
            )
        data = json.loads(path.read_text(encoding="utf-8"))
        token = str(data.get(TOKEN_KEYS[platform]) or "")
        if not token:
            raise ConfigError(
                platform + " token file has no " + TOKEN_KEYS[platform] + " field"
            )
        kwargs["token"] = token
    kwargs.update(overrides)
    return build(platform, **kwargs)
