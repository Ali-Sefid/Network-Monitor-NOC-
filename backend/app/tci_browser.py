"""One local, short-lived, operator-controlled TCI sign-in window."""
import asyncio
import json
import os
import re
from pathlib import Path
from contextlib import AsyncExitStack
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

from .config import settings

PORTAL = "https://myftth.tci.ir/service/"
DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩٫", "01234567890123456789.")
END_DATE = re.compile(r"تاریخ\s*پایان\s*[:：]?\s*(\d{4}/\d{1,2}/\d{1,2})")


def parse_preview(balance: str, unit: str, end_date: str) -> dict:
    value = balance.translate(DIGITS).strip().replace("٬", "").replace(",", "")
    date = END_DATE.search(end_date.translate(DIGITS))
    if (unit.strip() not in {"GB", "گیگابایت", "گیگا بایت"}
            or not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,6})?", value) or not date):
        raise ValueError("TCI did not report a readable GB balance and subscription end date.")
    year, month, day = map(int, date[1].split("/"))
    if not (1300 <= year <= 1600 and 1 <= month <= 12 and 1 <= day <= 31):
        raise ValueError("TCI reported an invalid subscription end date.")
    return {"remaining_gb": float(value), "persian_end_date": f"{year:04d}/{month:02d}/{day:02d}"}


async def read_preview(page) -> dict:
    url = urlsplit(page.url)
    if (url.scheme, url.netloc, url.path.rstrip("/")) != ("https", "myftth.tci.ir", "/service"):
        raise ValueError("Sign in to TCI, then open My Services and the fiber service details.")
    gauge = page.locator(".service-gauge-card.volume:visible")
    date = page.locator(".myRmDrSr-card:visible").get_by_text(
        re.compile(r"تاریخ\s*پایان\s*[:：]?\s*\d{4}/\d{1,2}/\d{1,2}"))
    if await gauge.count() != 1 or await date.count() != 1:
        raise ValueError("Open Details (جزئیات) for one fiber subscription in the TCI window.")
    balance = await gauge.locator(".gauge-value").inner_text(timeout=2000)
    unit = await gauge.locator(".gauge-sub").inner_text(timeout=2000)
    return parse_preview(balance, unit, await date.inner_text(timeout=2000))


class SignInRequired(Exception):
    pass


def profile_path(entry_id):
    return Path(settings.db_path).absolute().parent / "tci-chrome" / str(entry_id)


async def persistent_context(playwright, entry_id, *, headless):
    path = profile_path(entry_id)
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    return await playwright.chromium.launch_persistent_context(
        str(path), channel="chrome", headless=headless, timeout=10000, accept_downloads=False)


async def remember_session(context, entry_id):
    # Chrome may discard session-only cookies on close. Keep a portal-scoped
    # copy beside the dedicated profile so a later Chrome process can resume it.
    path = profile_path(entry_id) / "portal-session.json"
    cookies = await context.cookies([PORTAL])
    handle = NamedTemporaryFile(mode="w", dir=path.parent, delete=False)
    temp = Path(handle.name)
    try:
        with handle:
            json.dump(cookies, handle)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


async def restore_session(context, entry_id):
    path = profile_path(entry_id) / "portal-session.json"
    if path.is_file():
        cookies = json.loads(path.read_text(encoding="utf-8"))
        await context.add_cookies(cookies)


async def daily_preview(entry_id):
    from playwright.async_api import async_playwright

    async with portal.lock:
        if portal.session and portal.session[3] == entry_id:
            return None
        async with async_playwright() as playwright:
            context = await persistent_context(playwright, entry_id, headless=True)
            try:
                await restore_session(context, entry_id)
                page = context.pages[0] if context.pages else await context.new_page()
                await page.goto(PORTAL, wait_until="domcontentloaded", timeout=20000)
                url = urlsplit(page.url)
                if (url.scheme, url.netloc) != ("https", "myftth.tci.ir"):
                    raise ValueError("TCI moved outside the expected portal.")
                if "login" in url.path.lower() or await page.locator("input[type=password]:visible").count():
                    (profile_path(entry_id) / "portal-session.json").unlink(missing_ok=True)
                    raise SignInRequired()
                cards = page.locator(".mySerDash-serviceCard")
                await cards.first.wait_for(state="visible", timeout=8000)
                if await cards.count() != 1:
                    raise ValueError("Automatic refresh requires exactly one TCI service.")
                await cards.get_by_role("button", name=re.compile("جزئیات")).click(timeout=5000)
                await page.locator(".service-gauge-card.volume:visible .gauge-value").wait_for(timeout=8000)
                result = await read_preview(page)
                await remember_session(context, entry_id)
                return result
            finally:
                await context.close()


class PortalBrowser:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.session = None
        self.last_preview = None

    async def open(self, entry_id=None):
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            raise ValueError("Install the optional TCI browser dependencies on this computer.") from None
        async with self.lock:
            if self.session and not self.session[2].is_closed():
                raise ValueError("A TCI window is already open. Close it before starting another import.")
            await self._close()
            async with AsyncExitStack() as cleanup:
                playwright = await cleanup.enter_async_context(async_playwright())
                if entry_id:
                    context = await persistent_context(playwright, entry_id, headless=False)
                    cleanup.push_async_callback(context.close)
                    await restore_session(context, entry_id)
                    page = context.pages[0] if context.pages else await context.new_page()
                else:
                    browser = await playwright.chromium.launch(channel="chrome", headless=False, timeout=10000)
                    cleanup.push_async_callback(browser.close)
                    context = await browser.new_context(accept_downloads=False)
                    page = await context.new_page()
                await page.goto(PORTAL, wait_until="commit", timeout=15000)
                token = token_urlsafe(32)
                self.session = (token, cleanup.pop_all(), page, entry_id)
                asyncio.get_running_loop().call_later(600, lambda: asyncio.create_task(self.close(token)))
                return token

    async def preview(self, token: str):
        async with self.lock:
            if not self.session or self.session[0] != token or self.session[2].is_closed():
                raise ValueError("The TCI window has closed or expired. Open it again.")
            self.last_preview = None
            result = await read_preview(self.session[2])
            if self.session[3]:
                # Automatic refresh uses one unambiguous service per signed-in account.
                cards = self.session[2].locator(".mySerDash-serviceCard")
                if await cards.count() != 1:
                    raise ValueError("Daily refresh requires exactly one service in this TCI account. Use a one-time import instead.")
            self.last_preview = result
            return result, self.session[3]

    async def confirmed_preview(self, token: str):
        async with self.lock:
            if not self.session or self.session[0] != token or not self.session[3] or not self.last_preview:
                raise ValueError("Read the TCI preview before confirming.")
            if self.session[2].is_closed():
                raise ValueError("The TCI window has closed. Reconnect and read the balance again.")
            entry_id = self.session[3]
            await remember_session(self.session[2].context, entry_id)
            return self.last_preview, entry_id

    async def _close(self):
        if self.session:
            _, cleanup, _, _ = self.session
            self.session = None
            self.last_preview = None
            await cleanup.aclose()

    async def close(self, token=None):
        async with self.lock:
            if token is None or (self.session and self.session[0] == token):
                await self._close()


portal = PortalBrowser()
