from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from typing import Any

import aiohttp
from yarl import URL
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import (
    API_BASE,
    API_KEY,
    CONF_ACCOUNT_ID,
    CONF_CUSTOMER_ID,
    CONF_SESSION_COOKIES,
    DOMAIN,
    DYNAMIC_PRICES_URL,
    ENECO_WEB_BASE,
    OKTA_BASE,
    PRODUCTS_REFRESH_HOURS,
    UPDATE_INTERVAL_MINUTES,
)

_LOGGER = logging.getLogger(__name__)


class EnecoAuthError(Exception):
    """Raised when Eneco authentication fails."""


class EnecoServiceError(Exception):
    """Raised when the Eneco site misbehaves during login; credentials may still be valid."""


class EnecoTotpRequired(Exception):
    """Raised when Okta requires an email TOTP code to continue."""


class EnecoApiClient:
    """Low-level Eneco API client."""

    def __init__(self) -> None:
        self._session: aiohttp.ClientSession | None = None
        self._token: str | None = None
        self._customer_id: str | None = None
        self._account_id: str | None = None
        self._pending_totp_state: dict[str, Any] | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                cookie_jar=aiohttp.CookieJar(),
                timeout=aiohttp.ClientTimeout(total=30, connect=10),
                headers={
                    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
                },
            )
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    @property
    def _api_headers(self) -> dict[str, str]:
        headers = {"apikey": API_KEY}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    async def authenticate(self, username: str, password: str) -> None:
        """Start Okta authentication.

        Raises EnecoTotpRequired when Eneco asks for an email TOTP code.
        The caller must then invoke complete_totp() with the received code.
        """
        session = await self._get_session()

        async with session.get(f"{ENECO_WEB_BASE}/mijn-eneco/") as resp:
            await resp.read()

        async with session.get(f"{ENECO_WEB_BASE}/api/auth/csrf/") as resp:
            csrf_data = await resp.json(content_type=None)
        csrf_token = csrf_data.get("csrfToken")
        if not csrf_token:
            raise EnecoServiceError("Could not obtain CSRF token from Eneco")

        async with session.post(
            f"{ENECO_WEB_BASE}/api/auth/signin/okta/",
            data={
                "json": "true",
                "csrfToken": csrf_token,
                "callbackUrl": "/mijn-eneco/",
            },
        ) as resp:
            okta_init = await resp.json(content_type=None)
        okta_url = okta_init.get("url")
        if not okta_url:
            raise EnecoServiceError("No Okta redirect URL received from NextAuth")

        async with session.get(okta_url) as resp:
            okta_html = await resp.text()

        m = re.search(r'"stateToken"\s*:\s*"(.*?)"', okta_html)
        if not m:
            raise EnecoServiceError("Okta stateToken not found in login page HTML")
        # Okta embeds the token as a JSON string — decode escape sequences
        state_token = _unescape_okta_string(m.group(1))

        state = await self._post_json(
            session,
            f"{OKTA_BASE}/idp/idx/introspect",
            {"stateToken": state_token},
        )

        # May raise EnecoTotpRequired — caller handles it
        state = await self._run_auth_loop(session, state, username, password)
        await self._finalise_auth(session, state)

    async def complete_totp(self, code: str) -> None:
        """Submit the email TOTP code to finish a paused authentication."""
        if self._pending_totp_state is None:
            raise EnecoAuthError("No pending TOTP challenge — call authenticate() first")

        session = await self._get_session()
        state = self._pending_totp_state

        remediations = state.get("remediation", {}).get("value", [])
        if not remediations:
            raise EnecoAuthError("Pending TOTP state has no remediation form")

        form = remediations[0]
        href = form.get("href")
        if not href:
            raise EnecoAuthError("TOTP remediation form has no action URL")

        post: dict[str, Any] = {}
        for field in form.get("value", []):
            name = field.get("name", "")
            is_secret = field.get("secret", False)
            if name == "credentials":
                post[name] = {"passcode": code}
            elif "value" in field and not is_secret:
                post[name] = field["value"]

        _LOGGER.debug("Submitting TOTP code to %s", href)
        state = await self._post_json(session, href, post)

        # There should be no more remediations after a correct TOTP code
        if "success" not in state:
            # One more loop iteration in case Okta adds a step
            state = await self._run_auth_loop(session, state, "", "")

        self._pending_totp_state = None
        await self._finalise_auth(session, state)

    @staticmethod
    def _flatten_authenticator_option(value: Any) -> dict[str, Any] | None:
        """Normalize an Okta IDX authenticator option value to a flat dict.

        Okta IDX returns options in a nested form structure:
          {"form": {"value": [{"name": "id", "value": "..."}, {"name": "methodType", "value": "..."}]}}
        We need to flatten this to {"id": "...", "methodType": "..."} before posting.
        """
        if not isinstance(value, dict):
            return None
        if "form" in value:
            return {
                fv["name"]: fv["value"]
                for fv in value["form"].get("value", [])
                if "name" in fv and "value" in fv
            }
        return value

    async def _run_auth_loop(
        self,
        session: aiohttp.ClientSession,
        initial_state: dict[str, Any],
        username: str,
        password: str,
    ) -> dict[str, Any]:
        """Walk through Okta IDX remediation steps; detect TOTP challenge."""
        state = initial_state
        password_submitted = False

        for i in range(15):
            remediation_names = [
                r.get("name") for r in state.get("remediation", {}).get("value", [])
            ]
            _LOGGER.debug(
                "Eneco IDX step %d — top-level keys: %s | remediations: %s",
                i,
                list(state.keys()),
                remediation_names,
            )
            # Log field names inside each form (without values, to avoid leaking secrets)
            for rem in state.get("remediation", {}).get("value", []):
                field_names = [f.get("name") for f in rem.get("value", [])]
                _LOGGER.debug(
                    "  form '%s' href=%s fields=%s",
                    rem.get("name"),
                    rem.get("href"),
                    field_names,
                )

            if "success" in state:
                return state

            for msg in state.get("messages", {}).get("value", []):
                _LOGGER.debug("Okta message: %s", msg.get("message", msg))

            remediations = state.get("remediation", {}).get("value", [])
            if not remediations:
                msgs = state.get("messages", {}).get("value", [])
                detail = msgs[0].get("message", "unknown") if msgs else "no remediations"
                raise EnecoAuthError(f"Okta authentication blocked: {detail}")

            form = remediations[0]
            form_name = form.get("name", "")
            href = form.get("href")

            if not href:
                raise EnecoAuthError(f"Okta form '{form_name}' has no action URL")

            post: dict[str, Any] = {}
            totp_needed = False

            for field in form.get("value", []):
                name = field.get("name", "")
                is_secret = field.get("secret", False)

                if name == "identifier":
                    post[name] = username
                elif name == "credentials":
                    if password_submitted:
                        # A second credentials challenge after password = email TOTP
                        _LOGGER.debug("Eneco IDX — email TOTP challenge detected at step %d", i)
                        totp_needed = True
                        break
                    post[name] = {"passcode": password}
                    password_submitted = True
                elif name == "authenticator":
                    options = field.get("options", [])
                    flat_options = [
                        self._flatten_authenticator_option(o.get("value")) for o in options
                    ]
                    chosen = next(
                        (f for f in flat_options if isinstance(f, dict) and f.get("methodType") == "password"),
                        flat_options[0] if flat_options else None,
                    )
                    _LOGGER.debug("Okta authenticator chosen: %s", chosen)
                    if chosen is not None:
                        post[name] = chosen
                elif "value" in field and not is_secret:
                    post[name] = field["value"]

            if totp_needed:
                self._pending_totp_state = state
                raise EnecoTotpRequired("Eneco requires an email verification code")

            _LOGGER.debug(
                "Eneco IDX step %d — posting to %s with keys: %s",
                i,
                href,
                list(post.keys()),
            )
            state = await self._post_json(session, href, post)

        raise EnecoAuthError(
            f"Okta IDX loop exceeded maximum iterations. "
            f"Last state keys: {list(state.keys())} | "
            f"Last remediations: {[r.get('name') for r in state.get('remediation', {}).get('value', [])]}"
        )

    async def _finalise_auth(
        self, session: aiohttp.ClientSession, state: dict[str, Any]
    ) -> None:
        """Follow the success URL and extract the ID token + account IDs."""
        success_href = state.get("success", {}).get("href")
        if not success_href:
            raise EnecoServiceError("Okta success state has no href")

        async with session.get(success_href) as resp:
            success_html = await resp.text()

        _LOGGER.debug("Post-auth page length: %d chars", len(success_html))

        if m := re.search(r'"idToken"\s*:\s*"(.*?)"', success_html):
            self._token = m.group(1)
        if m := re.search(r'"customerId"\s*:\s*(\d+)', success_html):
            self._customer_id = m.group(1)
        if m := re.search(r'"accountId"\s*:\s*(\d+)', success_html):
            self._account_id = m.group(1)

        if not self._token:
            raise EnecoServiceError("idToken not found in post-authentication page")
        if not self._customer_id or not self._account_id:
            raise EnecoServiceError("Customer/account IDs not found in post-authentication page")

        _LOGGER.debug(
            "Authenticated — customer=%s account=%s",
            self._customer_id,
            self._account_id,
        )

    # ------------------------------------------------------------------
    # Session-cookie persistence (avoids repeated TOTP on restart)
    # ------------------------------------------------------------------

    def get_session_cookies(self) -> list[dict[str, Any]]:
        """Return current session cookies as a JSON-serialisable list."""
        if not self._session or self._session.closed:
            return []
        jar = self._session.cookie_jar
        # aiohttp has no public API for the host-only flag. Without it a
        # host-only cookie is restored as a domain cookie, which is broader
        # than the server asked for but still works.
        host_only: set[tuple[str, str]] = getattr(jar, "_host_only_cookies", set())
        cookies = []
        for morsel in jar:
            # The jar always fills in domain and path when it stores a cookie
            domain = morsel["domain"]
            if not domain:
                continue
            cookies.append(
                {
                    "name": morsel.key,
                    "value": morsel.value,
                    "domain": domain,
                    "path": morsel["path"] or "/",
                    "host_only": (domain, morsel.key) in host_only,
                    "secure": bool(morsel["secure"]),
                    "expires": morsel["expires"] or "",
                }
            )
        return cookies

    @property
    def account_ids(self) -> dict[str, str]:
        """Return the customer and account IDs known to this client."""
        ids = {}
        if self._customer_id:
            ids[CONF_CUSTOMER_ID] = self._customer_id
        if self._account_id:
            ids[CONF_ACCOUNT_ID] = self._account_id
        return ids

    def set_account_ids(self, customer_id: str | None, account_id: str | None) -> None:
        """Preset IDs from an earlier login.

        The session endpoint is not known to always include them, and the
        token alone cannot fetch products.
        """
        self._customer_id = customer_id
        self._account_id = account_id

    async def restore_session_cookies(self, cookies: list[dict[str, Any]]) -> None:
        """Load stored cookies into the session jar."""
        session = await self._get_session()
        for c in cookies:
            domain = str(c.get("domain", "")).lstrip(".")
            name = c.get("name")
            if not domain or not name:
                continue
            path = c.get("path") or "/"
            jar_cookie: SimpleCookie = SimpleCookie()
            jar_cookie[name] = c.get("value", "")
            morsel = jar_cookie[name]
            morsel["path"] = path
            if not c.get("host_only"):
                morsel["domain"] = domain
            if c.get("secure"):
                morsel["secure"] = True
            if c.get("expires"):
                morsel["expires"] = c["expires"]
            session.cookie_jar.update_cookies(jar_cookie, URL(f"https://{domain}{path}"))

    async def refresh_token_from_session(self) -> bool | None:
        """Obtain a fresh idToken from the NextAuth session endpoint.

        Returns:
            True  — session valid, token refreshed
            False — session has expired (server responded but no token found)
            None  — could not reach the server (network / timeout error)
        """
        session = await self._get_session()
        try:
            async with session.get(f"{ENECO_WEB_BASE}/api/auth/session") as resp:
                if resp.status != 200:
                    _LOGGER.debug("Session endpoint returned %d", resp.status)
                    return None
                data = await resp.json(content_type=None)

            _LOGGER.debug("NextAuth session response keys: %s", sorted(data))

            id_token = (
                data.get("idToken")
                or data.get("accessToken")
                or data.get("user", {}).get("idToken")
            )
            if not id_token:
                return False  # Server responded but session is gone

            self._token = id_token

            data_str = json.dumps(data)
            if m := re.search(r'"customerId"\s*:\s*(\d+)', data_str):
                self._customer_id = m.group(1)
            if m := re.search(r'"accountId"\s*:\s*(\d+)', data_str):
                self._account_id = m.group(1)

            return bool(self._token and self._customer_id and self._account_id)

        except Exception as err:
            _LOGGER.debug("Session refresh failed: %s", err)
            return None

    # ------------------------------------------------------------------
    # Data endpoints
    # ------------------------------------------------------------------

    async def get_products(self) -> dict[str, Any]:
        session = await self._get_session()
        url = (
            f"{API_BASE}/dxpweb/v2/nl/eneco/customers/{self._customer_id}"
            f"/accounts/{self._account_id}/products?includeproductrates=true"
        )
        async with session.get(url, headers=self._api_headers) as resp:
            if resp.status == 401:
                raise EnecoAuthError("API token rejected (401)")
            resp.raise_for_status()
            return await resp.json(content_type=None)

    async def get_usages(
        self, start: str, aggregation: str = "Day", interval: str = "Hour"
    ) -> dict[str, Any]:
        session = await self._get_session()
        params = {
            "aggregation": aggregation,
            "interval": interval,
            "start": start,
            "addBudget": "true",
            "addWeather": "false",
            "extrapolate": "false",
        }
        url = (
            f"{API_BASE}/dxpweb/nl/eneco/customers/{self._customer_id}"
            f"/accounts/{self._account_id}/usages"
        )
        async with session.get(url, params=params, headers=self._api_headers) as resp:
            if resp.status == 401:
                raise EnecoAuthError("API token rejected (401)")
            resp.raise_for_status()
            return await resp.json(content_type=None)

    async def get_dynamic_prices(self, date: str) -> dict[str, Any]:
        """Fetch all-in hourly prices (incl. VAT) for the given local date.

        The endpoint is public: it needs only the API key. Sending no bearer
        token keeps prices working while the login is broken or expired.
        """
        session = await self._get_session()
        params = {"start": date, "interval": "Hour", "aggregation": "Day"}
        async with session.get(
            DYNAMIC_PRICES_URL, params=params, headers={"apikey": API_KEY}
        ) as resp:
            resp.raise_for_status()
            return await resp.json(content_type=None)

    @staticmethod
    async def _post_json(
        session: aiohttp.ClientSession,
        url: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        async with session.post(
            url,
            data=json.dumps(payload),
            headers={"Content-Type": "application/json"},
        ) as resp:
            return await resp.json(content_type=None)


# ------------------------------------------------------------------
# Coordinator
# ------------------------------------------------------------------


class EnecoCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Manages periodic Eneco tariff data updates."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(minutes=UPDATE_INTERVAL_MINUTES),
        )
        self.entry = entry
        self._client = EnecoApiClient()
        self._authenticated = False
        # Set after Okta rejects the credentials. Retrying a rejected password
        # every poll risks an account lockout; the reauth flow reloads the
        # entry, which creates a new coordinator and clears this.
        self._login_blocked = False
        self._products: dict[str, Any] = {}
        self._products_fetched: datetime | None = None
        # Polls to skip after failed product fetches, so a broken Eneco login
        # page is not hit with a full login every 30 minutes.
        self._products_failures = 0
        self._products_skip_polls = 0

    async def _async_update_data(self) -> dict[str, Any]:
        today = datetime.now().strftime("%Y-%m-%d")
        tomorrow = (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d")
        raw: dict[str, Any] = {"products": await self._get_products()}

        try:
            raw["prices_today"] = await self._client.get_dynamic_prices(today)
            _LOGGER.debug("Eneco dynamic prices (today) fetched")
        except Exception as err:
            _LOGGER.warning("Failed to fetch Eneco dynamic prices (today): %s", err)

        try:
            raw["prices_tomorrow"] = await self._client.get_dynamic_prices(tomorrow)
            _LOGGER.debug("Eneco dynamic prices (tomorrow) fetched")
        except Exception as err:
            _LOGGER.debug("No Eneco dynamic prices for tomorrow yet: %s", err)

        data = _parse_tariff_data(raw)
        data["electricity_rate_fetched"] = self._products_fetched
        return data

    async def _get_products(self) -> dict[str, Any]:
        """Return the contract products, logging in only when they are stale.

        Products change rarely, so they are cached for hours instead of being
        fetched every poll. Every fetch may need a full Okta login.
        Login problems never fail the update: the prices do not need a login.
        """
        if self._login_blocked:
            return self._products
        if self._products_fetched is not None and datetime.now(
            timezone.utc
        ) - self._products_fetched < timedelta(hours=PRODUCTS_REFRESH_HOURS):
            if self._authenticated:
                await self._keep_session_alive()
            return self._products
        if self._products_skip_polls:
            self._products_skip_polls -= 1
            return self._products

        try:
            products = await self._fetch_products()
        except (EnecoAuthError, EnecoTotpRequired) as err:
            self._login_blocked = True
            await self._reset_client()
            _LOGGER.warning(
                "Eneco login rejected, contract rate paused until re-authentication "
                "(prices keep updating): %s",
                err,
            )
            self.entry.async_start_reauth(self.hass)
            return self._products
        except Exception as err:
            self._products_failures += 1
            self._products_skip_polls = min(
                2 ** (self._products_failures - 1) - 1,
                PRODUCTS_REFRESH_HOURS * 60 // UPDATE_INTERVAL_MINUTES - 1,
            )
            _LOGGER.warning(
                "Failed to fetch Eneco products, retrying in %d minutes: %s",
                (self._products_skip_polls + 1) * UPDATE_INTERVAL_MINUTES,
                err,
            )
            return self._products

        self._products_failures = 0
        self._products = products
        self._products_fetched = datetime.now(timezone.utc)
        await self._save_cookies()
        _LOGGER.debug("Eneco products fetched")
        return products

    async def _keep_session_alive(self) -> None:
        """Touch the session between product fetches.

        Without this the session sits idle for hours, and if Eneco ends idle
        sessions sooner, every product fetch needs a full login.
        """
        refreshed = await self._client.refresh_token_from_session()
        if refreshed:
            await self._save_cookies()
        elif refreshed is False:
            _LOGGER.debug("Eneco session ended, the next products fetch logs in again")
            self._authenticated = False

    async def _fetch_products(self) -> dict[str, Any]:
        """Fetch products, escalating from the current token to a full login."""
        if not self._authenticated and await self._authenticate():
            try:
                return await self._client.get_products()
            except EnecoAuthError as err:
                # Okta accepted the password, so this is not a credential problem
                raise EnecoServiceError(f"Token rejected right after login: {err}") from err

        try:
            return await self._client.get_products()
        except EnecoAuthError:
            _LOGGER.debug("Eneco token rejected, refreshing it from the session")

        refreshed = await self._client.refresh_token_from_session()
        if refreshed is None:
            raise EnecoServiceError("Eneco session endpoint unreachable")
        if refreshed:
            try:
                return await self._client.get_products()
            except EnecoAuthError:
                # The session can keep handing out the same expired token
                _LOGGER.debug("Refreshed Eneco token also rejected, logging in again")

        await self._reset_client()
        await self._login()
        try:
            return await self._client.get_products()
        except EnecoAuthError as err:
            raise EnecoServiceError(f"Token rejected right after login: {err}") from err

    async def _reset_client(self) -> None:
        """Start over with an empty cookie jar and no stored session."""
        self._authenticated = False
        await self._client.close()
        self._client = EnecoApiClient()
        self.hass.config_entries.async_update_entry(
            self.entry,
            data={k: v for k, v in self.entry.data.items() if k != CONF_SESSION_COOKIES},
        )

    async def _authenticate(self) -> bool:
        """Authenticate, preferring the stored session. Return True after a full login."""
        stored_cookies: list[dict] = self.entry.data.get(CONF_SESSION_COOKIES, [])

        if stored_cookies:
            self._client.set_account_ids(
                self.entry.data.get(CONF_CUSTOMER_ID), self.entry.data.get(CONF_ACCOUNT_ID)
            )
            await self._client.restore_session_cookies(stored_cookies)
            restored = await self._client.refresh_token_from_session()
            if restored is None:
                # A full login now could demand an email code and throw away
                # a session that is probably still valid.
                raise EnecoServiceError("Eneco session endpoint unreachable")
            if restored:
                _LOGGER.debug("Eneco session restored from stored cookies")
                self._authenticated = True
                return False
            _LOGGER.debug("Stored session expired, falling back to full login")
            # Stale cookies interfere with the Okta login redirect
            await self._client.close()
            self._client = EnecoApiClient()

        await self._login()
        return True

    async def _login(self) -> None:
        # EnecoTotpRequired propagates: the code can only be entered in the
        # config flow, so the caller starts a reauth.
        await self._client.authenticate(
            self.entry.data[CONF_USERNAME],
            self.entry.data[CONF_PASSWORD],
        )
        self._authenticated = True
        await self._save_cookies()

    async def _save_cookies(self) -> None:
        cookies = self._client.get_session_cookies()
        if cookies:
            self.hass.config_entries.async_update_entry(
                self.entry,
                data={
                    **self.entry.data,
                    CONF_SESSION_COOKIES: cookies,
                    **self._client.account_ids,
                },
            )

    async def async_shutdown(self) -> None:
        await self._client.close()
        await super().async_shutdown()


# ------------------------------------------------------------------
# Data parsing helpers
# ------------------------------------------------------------------


def _parse_tariff_data(raw: dict[str, Any]) -> dict[str, Any]:
    now_utc = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    next_utc = now_utc + timedelta(hours=1)

    prices_today = _extract_dynamic_prices(raw.get("prices_today", {}), "electricity")
    prices_tomorrow = _extract_dynamic_prices(raw.get("prices_tomorrow", {}), "electricity")
    all_prices = prices_today + prices_tomorrow

    current_entry = _price_entry_at(all_prices, now_utc)
    next_entry = _price_entry_at(all_prices, next_utc)

    # Daily stats from today's prices
    max_entry = max(prices_today, key=lambda x: x["price"]) if prices_today else None
    min_entry = min(prices_today, key=lambda x: x["price"]) if prices_today else None
    max_price = max_entry["price"] if max_entry else None
    min_price = min_entry["price"] if min_entry else None
    max_ts = datetime.fromisoformat(max_entry["start"].replace("Z", "+00:00")) if max_entry else None
    min_ts = datetime.fromisoformat(min_entry["start"].replace("Z", "+00:00")) if min_entry else None

    current_price = current_entry["price"] if current_entry else None
    pct_of_range: float | None = None
    pct_of_highest: float | None = None
    if current_price is not None and max_price is not None and min_price is not None:
        price_range = max_price - min_price
        if price_range > 0:
            pct_of_range = round((current_price - min_price) / price_range * 100, 1)
        if max_price > 0:
            pct_of_highest = round(current_price / max_price * 100, 1)

    # Gas changes daily — grab the first slice's price
    gas_slices = _extract_dynamic_prices(raw.get("prices_today", {}), "gas")
    gas_price = gas_slices[0]["price"] if gas_slices else _extract_gas_price(raw.get("products", {}))

    return {
        "electricity_current_price": current_price,
        "electricity_current_rating": current_entry.get("rating") if current_entry else None,
        "electricity_current_market_price": current_entry.get("market") if current_entry else None,
        "electricity_next_price": next_entry["price"] if next_entry else None,
        "electricity_next_rating": next_entry.get("rating") if next_entry else None,
        "electricity_next_market_price": next_entry.get("market") if next_entry else None,
        "electricity_average_price": _get_product_average(raw.get("prices_today", {}), "electricity"),
        "electricity_highest_price": max_price,
        "electricity_lowest_price": min_price,
        "electricity_highest_price_time": max_ts,
        "electricity_lowest_price_time": min_ts,
        "electricity_current_pct_of_range": pct_of_range,
        "electricity_current_pct_of_highest": pct_of_highest,
        "electricity_rate": _extract_electricity_price(raw.get("products", {})),
        "gas_current_price": gas_price,
        "electricity_prices_today": prices_today,
        "electricity_prices_tomorrow": prices_tomorrow,
    }


def _extract_dynamic_prices(
    data: dict[str, Any], product_type: str = "electricity"
) -> list[dict[str, Any]]:
    """Parse slices from the /dxpweb/public/nl/eneco/dynamic/prices endpoint.

    Structure: data.products[{productType}].slices[].{start, price.total, price.rating}
    Timestamps are UTC (trailing 'Z').
    """
    for product in data.get("data", {}).get("products", []):
        if product.get("productType") != product_type:
            continue
        entries = []
        for slice_ in product.get("slices", []):
            ts = slice_.get("start")
            price_obj = slice_.get("price", {})
            price = _to_float(price_obj.get("total"))
            rating = price_obj.get("rating", "average")
            market = next(
                (_to_float(c.get("cost")) for c in price_obj.get("components", []) if c.get("type") == "wholesale"),
                None,
            )
            if ts and price is not None:
                entry: dict[str, Any] = {"start": ts, "price": round(price, 7), "rating": rating}
                if market is not None:
                    entry["market"] = round(market, 7)
                entries.append(entry)
        return entries
    return []


def _get_product_average(data: dict[str, Any], product_type: str = "electricity") -> float | None:
    """Return the averagePrice field from the product-level response."""
    for product in data.get("data", {}).get("products", []):
        if product.get("productType") == product_type:
            return _to_float(product.get("averagePrice"))
    return None


def _price_entry_at(
    prices: list[dict[str, Any]], dt_utc: datetime
) -> dict[str, Any] | None:
    """Return the price entry whose UTC hour matches dt_utc."""
    for entry in prices:
        ts = entry.get("start", "")
        try:
            entry_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if entry_dt == dt_utc:
                return entry
        except ValueError:
            continue
    return None


def _iter_products(products: dict[str, Any]):
    # Actual structure: {"data": {"products": [...]}}
    data = products.get("data")
    if isinstance(data, dict):
        prods = data.get("products")
        if isinstance(prods, list):
            return prods
    # Fallback for other possible structures
    for key in ("products", "items"):
        candidate = products.get(key)
        if isinstance(candidate, list):
            return candidate
    return products if isinstance(products, list) else []


def _product_type_name(product: dict[str, Any]) -> str:
    """Return the normalised type name for a product dict."""
    type_field = product.get("type", {})
    if isinstance(type_field, dict):
        return type_field.get("name", "").lower()
    return str(type_field).lower()


def _find_rate(product: dict[str, Any]) -> float | None:
    # Actual structure: unitRates[].vatIncluded
    unit_rates = product.get("unitRates", [])
    if isinstance(unit_rates, list):
        for rate in unit_rates:
            if isinstance(rate, dict):
                val = _to_float(rate.get("vatIncluded"))
                if val is not None:
                    return val
    return None


def _extract_gas_price(products: dict[str, Any]) -> float | None:
    for product in _iter_products(products):
        if not isinstance(product, dict):
            continue
        if _product_type_name(product) == "gas":
            return _find_rate(product)
    return None


def _extract_electricity_price(products: dict[str, Any]) -> float | None:
    for product in _iter_products(products):
        if not isinstance(product, dict):
            continue
        if _product_type_name(product) == "electricity":
            return _find_rate(product)
    return None


def _to_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _unescape_okta_string(s: str) -> str:
    """Decode escape sequences Okta embeds in HTML-inlined JSON (e.g. \\x2D → -)."""
    # Simple hex escape replacement; avoids full unicode_escape codec pitfalls
    import re as _re
    return _re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
