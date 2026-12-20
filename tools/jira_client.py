"""Minimal Jira Cloud client: find an open issue by label, or create one. Uses the REST API v2 with plain-text descriptions.
A custom transport can be injected for tests."""
import base64, json, urllib.error, urllib.parse, urllib.request

def default_transport(method, url, headers, body):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read().decode("utf-8")
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode("utf-8", "replace")[:500]}

class JiraClient:
    def __init__(self, base_url, email, api_token, project, issue_type="Task", transport=None):
        self.base = base_url.rstrip("/")
        self.project = project
        self.issue_type = issue_type
        self.transport = transport or default_transport
        token = base64.b64encode(f"{email}:{api_token}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Accept": "application/json", "Content-Type": "application/json"}

    def find_open(self, label):
        jql = f'project = "{self.project}" AND labels = "{label}" AND statusCategory != Done'
        url = f"{self.base}/rest/api/2/search?jql={urllib.parse.quote(jql)}&maxResults=1&fields=key"
        status, body = self.transport("GET", url, self.headers, None)
        if status != 200:
            raise RuntimeError(f"Jira search failed: {status} {body}")
        issues = body.get("issues", [])
        return issues[0]["key"] if issues else None

    def create(self, summary, description, labels):
        payload = {"fields": {"project": {"key": self.project}, "issuetype": {"name": self.issue_type},
                              "summary": summary[:250], "description": description, "labels": labels}}
        status, body = self.transport("POST", f"{self.base}/rest/api/2/issue", self.headers, payload)
        if status not in (200, 201):
            raise RuntimeError(f"Jira create failed: {status} {body}")
        return body.get("key")

    def create_once(self, label, summary, description, extra_labels=()):
        """Create an issue unless an open one already carries the label. Returns (key, created)."""
        existing = self.find_open(label)
        if existing:
            return existing, False
        return self.create(summary, description, [label, *extra_labels]), True
