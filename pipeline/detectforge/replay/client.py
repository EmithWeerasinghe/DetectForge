"""Real Wazuh API logtest transport (PLAN.md §13.3). Live only (CI / HT-09).

Implements the LogtestTransport protocol over the Wazuh 4.14.11 API:
authenticate for a JWT, PUT /logtest with an optional session token, and
DELETE /logtest/sessions/{token}. Not exercised offline; the session logic is
tested against a mock. TLS verification is on by default; the local lab CA path
can be supplied for the self-signed manager cert.
"""

from __future__ import annotations


class WazuhLogtestClient:
    def __init__(
        self,
        base_url: str,
        user: str,
        password: str,
        verify: bool | str = True,
        timeout: int = 30,
    ) -> None:
        import requests  # local import: only needed on the live path

        self._requests = requests
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify = verify
        self._session = requests.Session()
        self._token = self._authenticate(user, password)

    def _authenticate(self, user: str, password: str) -> str:
        r = self._session.post(
            f"{self.base_url}/security/user/authenticate",
            auth=(user, password),
            verify=self.verify,
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()["data"]["token"]

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._token}"}

    def logtest(self, log: str, log_format: str, location: str, token: str | None) -> dict:
        payload = {"event": log, "log_format": log_format, "location": location}
        if token:
            payload["token"] = token
        r = self._session.put(
            f"{self.base_url}/logtest",
            json=payload,
            headers=self._headers(),
            verify=self.verify,
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

    def delete_session(self, token: str) -> tuple[int, dict]:
        r = self._session.delete(
            f"{self.base_url}/logtest/sessions/{token}",
            headers=self._headers(),
            verify=self.verify,
            timeout=self.timeout,
        )
        try:
            body = r.json()
        except ValueError:
            body = {}
        return r.status_code, body
