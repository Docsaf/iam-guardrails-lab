"""Load the organization-specific environment file and resolve account aliases.

The tracked files (desired_state.json, rules, code) carry no account IDs or names. Each organization keeps its values in
config/environment.json, which is git-ignored; config/environment.example.json shows the shape.
"""
import json, os, re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DEFAULT_PATHS = [os.path.join(ROOT, "config", "environment.json"), os.path.join(ROOT, "config", "environment.example.json")]
ACCOUNT_ID = re.compile(r"^\d{12}$")

def load_environment(path=None):
    """Return the environment dict. With no path, use config/environment.json, else the example file."""
    candidates = [path] if path else DEFAULT_PATHS
    for p in candidates:
        if p and os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                env = json.load(fh)
            env["_source"] = p
            return env
    raise FileNotFoundError(f"no environment file found in {candidates}")

def resolve_account(value, env):
    """A 12-digit ID passes through; anything else must be an alias defined in env['accounts']."""
    if ACCOUNT_ID.match(str(value)):
        return str(value)
    accounts = env.get("accounts") or {}
    if value not in accounts:
        raise KeyError(f"account alias '{value}' is not defined in {env.get('_source', 'the environment file')}")
    return str(accounts[value])

def protected_groups(desired, env):
    """Merge protected groups from the desired state (generic limits) and the environment (expected members, extra groups)."""
    out = {}
    for name, spec in (desired.get("protected_groups") or {}).items():
        out[name] = dict(spec or {})
    for name, spec in (env.get("protected_groups") or {}).items():
        out.setdefault(name, {}).update(spec or {})
    return out
