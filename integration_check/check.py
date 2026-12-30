"""Check an inventory of integrations between clouds, SaaS and AI agents."""

from datetime import date

KINDS = ("mcp", "api", "event", "connector", "pipeline")
AUTH = {  # how strongly the integration proves who it is
    "federated": "strong", "managed-identity": "strong", "mtls": "strong", "oauth-user": "strong",
    "oauth-app": "stored", "secret": "stored", "api-key": "stored", "none": "none",
}
SENSITIVE = ("confidential", "restricted")


def check(inventory, today):
    """Return a list of (severity, integration, finding)."""
    systems, rules, findings, credentials = inventory["systems"], inventory["rules"], [], {}
    for name, item in inventory["integrations"].items():
        add = lambda severity, text: findings.append((severity, name, text))
        for end in ("from", "to"):
            if item[end] not in systems:
                raise ValueError(f"{name}: unknown system {item[end]}")
        if item["kind"] not in KINDS or item["auth"] not in AUTH or item["access"] not in ("read", "write", "admin"):
            raise ValueError(f"{name}: unknown kind, auth or access")
        data, strength = systems[item["to"]]["data"], AUTH[item["auth"]]

        if not item.get("owner"):
            add("high", "no owner")
        if strength == "none":
            add("high", "no authentication")
        if strength == "stored":
            if not item.get("rotated"):
                add("high", f"stored {item['auth']} has no rotation date")
            else:
                age = (today - date.fromisoformat(item["rotated"])).days
                if age > rules["rotate_every_days"]:
                    add("high", f"{item['auth']} is {age} days old, limit is {rules['rotate_every_days']}")
            if item.get("credential"):
                credentials.setdefault(item["credential"], []).append(name)
        if item["access"] == "admin":
            add("high", f"has admin access to {item['to']}")
        if item.get("public") and data in SENSITIVE:
            add("high", f"reaches {data} data over a public endpoint")
        if not item.get("logged"):
            add("high" if data in SENSITIVE else "medium", "calls are not logged")
        if item["kind"] == "mcp":
            if not item.get("tools"):
                add("high", "no tool allow list, so new tools are available to the agent automatically")
            if item["access"] != "read" and not item.get("approval"):
                add("high", "an agent can make changes without approval")
        if item["kind"] == "event" and not item.get("dead_letter"):
            add("medium", "failed events are lost, because there is no dead-letter queue")
        reviewed = item.get("reviewed")
        if not reviewed:
            add("medium", "never reviewed")
        elif (today - date.fromisoformat(reviewed)).days > rules["review_every_days"]:
            add("medium", f"last reviewed on {reviewed}")
    for credential, names in credentials.items():
        if len(names) > 1:
            findings.append(("high", ", ".join(names), f"share the credential {credential}"))
    return sorted(findings, key=lambda f: (f[0] != "high", f[1]))
