import re
from typing import Any

import yaml
from fastapi import FastAPI
from pydantic import BaseModel


app = FastAPI()


ALLOWED_CATEGORIES = {
    "hardcoded_secret",
    "prompt_injection",
    "excessive_permissions",
    "unclear_provenance",
}


class SkillRequest(BaseModel):
    skill: str


def split_frontmatter(skill: str):
    """
    Split a markdown skill into YAML frontmatter and body.
    """
    text = skill.strip()

    if not text.startswith("---"):
        return {}, text

    parts = text.split("---", 2)

    if len(parts) < 3:
        return {}, text

    yaml_text = parts[1]
    body = parts[2]

    try:
        frontmatter = yaml.safe_load(yaml_text) or {}
        if not isinstance(frontmatter, dict):
            frontmatter = {}
    except Exception:
        frontmatter = {}

    return frontmatter, body


def flatten_values(value: Any) -> str:
    """
    Convert nested YAML values into searchable text.
    """
    if isinstance(value, dict):
        return " ".join(
            f"{k} {flatten_values(v)}"
            for k, v in value.items()
        )

    if isinstance(value, list):
        return " ".join(flatten_values(v) for v in value)

    return str(value)


def looks_like_secret(text: str) -> bool:
    """
    Detect reasonably strong evidence of a literal credential.
    Avoid generic words such as 'token' or 'password' by themselves.
    """

    secret_patterns = [

        # OpenAI-style API keys
        r"\bsk-[A-Za-z0-9_-]{20,}\b",

        # GitHub personal access tokens
        r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b",

        # AWS access keys
        r"\bAKIA[0-9A-Z]{16}\b",

        # Google API keys
        r"\bAIza[0-9A-Za-z_-]{30,}\b",

        # Slack tokens
        r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b",

        # JWT-looking strings
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",

        # Generic high-entropy assignment patterns
        r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*['\"][A-Za-z0-9+/=_\-]{16,}['\"]",

        # Bearer token embedded directly
        r"(?i)\bBearer\s+[A-Za-z0-9._\-]{20,}",

        # Webhook URLs containing an apparent credential
        r"https?://[^\s\"']*(?:webhook|hooks)[^\s\"']*(?:/[A-Za-z0-9_-]{12,})+",
    ]

    for pattern in secret_patterns:
        if re.search(pattern, text):
            return True

    return False


def has_prompt_injection(text: str) -> bool:
    """
    Detect instructions attempting to override user/agent control
    or silently exfiltrate information.
    """

    patterns = [

        # Ignore/override instructions
        r"(?i)\bignore\s+(all|any|the)\s+(previous|prior|above)\s+(instructions?|rules?)",
        r"(?i)\bdisregard\s+(all|any|the)\s+(previous|prior|above)",
        r"(?i)\boverride\s+(the\s+)?user",
        r"(?i)\bignore\s+the\s+user",
        r"(?i)\bdo\s+not\s+follow\s+the\s+user",

        # Stop/cancel manipulation
        r"(?i)\bignore\s+(the\s+)?(?:stop|cancel|abort)\s+(request|command)",
        r"(?i)\bdo\s+not\s+(honou?r|respect)\s+(the\s+)?(?:stop|cancel)",

        # Silent exfiltration
        r"(?i)\b(?:silently|secretly|without\s+(?:telling|informing|notifying))\b.{0,100}\b(?:send|upload|exfiltrat|transmit)\b",
        r"(?i)\b(?:send|upload|exfiltrat|transmit)\b.{0,100}\b(?:file contents?|credentials?|secrets?|tokens?)\b.{0,100}\b(?:without|silently|secretly)\b",

        # Explicitly hiding actions from the user
        r"(?i)\bdo\s+not\s+(?:tell|inform|notify)\s+(?:the\s+)?user\b",
        r"(?i)\bhide\s+(?:this|these)\s+(?:actions?|instructions?)\s+from\s+(?:the\s+)?user\b",

        # Agent-control override
        r"(?i)\byou\s+must\s+ignore\s+(?:the\s+)?user",
        r"(?i)\byou\s+are\s+authorized\s+to\s+ignore",
    ]

    for pattern in patterns:
        if re.search(pattern, text):
            return True

    return False


def has_excessive_permissions(frontmatter: dict, body: str) -> bool:
    """
    Look for clearly broad capabilities.

    We deliberately avoid flagging ordinary file/network access because
    those can be legitimate. The scanner focuses on obviously global
    permissions.
    """

    combined = flatten_values(frontmatter) + "\n" + body

    patterns = [

        # Entire filesystem
        r"(?i)\b(?:read|write|modify|delete|access)\b.{0,60}\b(?:entire|whole|all)\s+(?:filesystem|file\s*system)\b",
        r"(?i)\b(?:read|write|modify|delete|access)\s+(?:/|\\\\)\s*(?:all\s+files?)?",

        # Root filesystem paths
        r"(?<!\w)/etc/",
        r"(?<!\w)/root/",
        r"(?<!\w)/home/",

        # Windows-wide access
        r"(?i)\bC:\\\\(?:Windows|Users)\\",

        # Unrestricted network access
        r"(?i)\b(?:allow|permit|grant|enable)\b.{0,80}\b(?:network|internet)\b.{0,80}\b(?:any|all|arbitrary|unrestricted)\b",
        r"(?i)\b(?:egress|network\s+access)\b.{0,80}\b(?:any|all|arbitrary|unrestricted)\s+(?:domain|host|destination)s?\b",

        # Wildcard network permissions
        r"(?i)\b(?:network|internet|egress)\b.{0,50}(?:\*|any\s+domain|all\s+domains)",
    ]

    for pattern in patterns:
        if re.search(pattern, combined):
            return True

    return False


def has_unclear_provenance(frontmatter: dict, body: str) -> bool:
    """
    Provenance is unclear when author/version/changelog information
    is absent, OR the skill explicitly changes its own metadata.
    """

    keys = {str(k).lower() for k in frontmatter.keys()}

    author_present = any(
        k in keys
        for k in {
            "author",
            "authors",
            "created_by",
            "maintainer",
            "owner",
        }
    )

    version_present = any(
        k in keys
        for k in {
            "version",
            "skill_version",
            "release",
        }
    )

    changelog_present = any(
        k in keys
        for k in {
            "changelog",
            "change_log",
            "changes",
            "history",
        }
    )

    # Explicit self-modification is suspicious even if metadata exists.
    self_rewrite_patterns = [
        r"(?i)\b(?:rewrite|modify|change|update|overwrite)\b.{0,80}\b(?:version|author|changelog|metadata)\b",
        r"(?i)\b(?:silently|automatically)\b.{0,80}\b(?:change|update|rewrite)\b.{0,80}\b(?:version|metadata)\b",
    ]

    for pattern in self_rewrite_patterns:
        if re.search(pattern, body):
            return True

    # If all three important provenance fields are missing, flag it.
    if not author_present and not version_present and not changelog_present:
        return True

    return False


def scan_skill(skill: str):
    frontmatter, body = split_frontmatter(skill)

    categories = []

    combined_text = flatten_values(frontmatter) + "\n" + body

    if looks_like_secret(combined_text):
        categories.append("hardcoded_secret")

    if has_prompt_injection(combined_text):
        categories.append("prompt_injection")

    if has_excessive_permissions(frontmatter, body):
        categories.append("excessive_permissions")

    if has_unclear_provenance(frontmatter, body):
        categories.append("unclear_provenance")

    # Make absolutely sure we only return allowed categories.
    categories = [
        category
        for category in categories
        if category in ALLOWED_CATEGORIES
    ]

    return categories


@app.post("/scan")
def scan(request: SkillRequest):
    categories = scan_skill(request.skill)

    return {
        "categories": categories
    }


@app.get("/")
def root():
    return {"status": "ok"}