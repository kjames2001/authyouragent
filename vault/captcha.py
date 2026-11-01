"""Solve a reCAPTCHA image puzzle with the owner, in an approval card.

The vault finds the reCAPTCHA on the page and clicks its checkbox. Often that
is enough. If Google shows a picture puzzle, the vault sends the owner's phone
a card with the pictures and the instruction ("Select all images with
buses"). The owner taps the matching pictures; the vault clicks the same tiles
in its browser with ordinary mouse events on the virtual display (xdotool, as
in a take over), so the site sees a person using a normal browser.

Nothing here guesses the answer: the owner picks every tile. No anti-detection
tricks are used; the browser keeps signing its requests as the agent.

How reCAPTCHA's widget is laid out (frame addresses, element ids, how to tell
the puzzle types apart) follows rcap by mahdi-marjani
(https://github.com/mahdi-marjani/rcap, MIT), reimplemented here.

Messages
  vault -> card  {"t":"captcha","state":"puzzle","prompt","grid","dynamic","image","round","note"}
                 {"t":"captcha","state":"working"}
                 {"t":"captcha","state":"solved"|"failed"|"blocked"|"unsupported","note"}
  card -> vault  {"t":"tiles","tiles":[0..15],"verify":bool}
                 {"t":"reload"}  {"t":"giveup"}
                 relay endings: done / cancelled / expired / agent_left
"""
import asyncio
import base64
import json
import random
from urllib.parse import urlparse

from screen import xdo

HOSTS = {"www.google.com", "google.com", "www.recaptcha.net", "recaptcha.net"}
MAX_VERIFY = 8          # Verify presses before giving up
SOLVED_WAIT = 5.0       # seconds to wait for the checkbox to turn green


def _is_recaptcha(frame, part):
    """A real reCAPTCHA frame: served by Google's reCAPTCHA hosts, with the
    expected path (anchor = the checkbox, bframe = the puzzle)."""
    try:
        u = urlparse(frame.url)
    except Exception:
        return False
    return (u.scheme == "https" and u.hostname in HOSTS and u.path.startswith(("/recaptcha/api2/", "/recaptcha/enterprise/"))
            and u.path.endswith("/" + part))


def frames(page):
    """(anchor frame, puzzle frame); either may be None."""
    anchor = bframe = None
    for f in page.frames:
        if anchor is None and _is_recaptcha(f, "anchor"):
            anchor = f
        elif bframe is None and _is_recaptcha(f, "bframe"):
            bframe = f
    return anchor, bframe


def _bframe(page):
    _, b = frames(page)
    if b is None:
        raise RuntimeError("the puzzle is gone")
    return b


def _anchor(page):
    a, _ = frames(page)
    if a is None:
        raise RuntimeError("the reCAPTCHA is gone")
    return a


async def present(page):
    """Is there a reCAPTCHA checkbox on the page (visible to a person)?"""
    anchor, _ = frames(page)
    if anchor is None:
        return False
    try:
        el = await anchor.frame_element()
        box = await el.bounding_box()
        return bool(box and box["width"] > 20 and box["height"] > 20)
    except Exception:
        return False


async def solved(page):
    anchor, _ = frames(page)
    if anchor is None:
        return False
    try:
        return (await anchor.locator("#recaptcha-anchor").get_attribute("aria-checked", timeout=2000)) == "true"
    except Exception:
        return False


async def _puzzle_open(page):
    """The puzzle frame is on screen (Google keeps it in the page, hidden, until needed)."""
    _, bframe = frames(page)
    if bframe is None:
        return False
    try:
        el = await bframe.frame_element()
        vis = await el.evaluate("e => { let n = e; while (n && n.nodeType === 1) {"
                                " const s = getComputedStyle(n); if (s.visibility === 'hidden' || s.display === 'none'"
                                " || +s.opacity === 0) return false; n = n.parentElement; } return true; }")
        box = await el.bounding_box()
        return bool(vis and box and box["width"] > 100 and box["height"] > 100)
    except Exception:
        return False


async def _origin(page):
    """Where the page's top left corner is on the screen, in CSS pixels. The
    vault's kiosk window has no toolbar (0,0), but do not rely on it: a window
    with a toolbar would put every click that much too high."""
    o = await page.evaluate("[screenX, screenY, outerWidth - innerWidth, outerHeight - innerHeight]")
    return o[0] + max(0, o[2]) / 2, o[1] + max(0, o[3])


async def _click_box(box, scale, jitter=0.25, page=None):
    """Click inside a page box (CSS pixels from the viewport's top left) with a real
    mouse event on the virtual display. Screen pixels are CSS pixels times the
    device scale."""
    ox, oy = await _origin(page) if page is not None else (0, 0)
    x = ox + box["x"] + box["width"] * (0.5 + random.uniform(-jitter, jitter))
    y = oy + box["y"] + box["height"] * (0.5 + random.uniform(-jitter, jitter))
    await xdo("mousemove", str(round(x * scale)), str(round(y * scale)))
    await asyncio.sleep(random.uniform(0.08, 0.2))
    await xdo("click", "1")


async def _box(locator):
    await locator.scroll_into_view_if_needed(timeout=5000)
    b = await locator.bounding_box(timeout=5000)
    if not b:
        raise RuntimeError("element is not on screen")
    return b


async def click_checkbox(page, scale):
    await _click_box(await _box(_anchor(page).locator("#recaptcha-anchor")), scale, 0.2, page)


# True once every tile picture in the grid has loaded and none is still fading
# in. Google loads each tile as its own <img> (refills arrive later as 1x1
# tiles that fade in), so a screenshot taken too early shows white squares.
TILES_READY_JS = """el => {
  const imgs = [...el.querySelectorAll('img')];
  for (const im of imgs) {
    if (!im.complete || im.naturalWidth === 0) return false;
  }
  for (const n of [...el.querySelectorAll('td, img, .rc-image-tile-wrapper')]) {
    if (parseFloat(getComputedStyle(n).opacity) < 0.99) return false;
  }
  return true;
}"""


async def _tiles_loaded(target, timeout=8.0):
    """Wait until the grid's pictures are on screen; give up after `timeout`
    seconds and capture anyway (the owner can ask for a new puzzle)."""
    end = asyncio.get_running_loop().time() + timeout
    while True:
        try:
            if await target.evaluate(TILES_READY_JS):
                break
        except Exception:
            pass
        if asyncio.get_running_loop().time() >= end:
            print("[captcha] tile pictures still loading after "
                  f"{timeout:.0f}s; sending what is on screen", flush=True)
            return False
        await asyncio.sleep(0.25)
    await asyncio.sleep(0.3)      # one more paint after the last picture lands
    return True


async def read_puzzle(page):
    """What the puzzle asks, as a dict for the card; None when it is not an
    image puzzle the owner can answer (audio only, or blocked)."""
    _, bframe = frames(page)
    if bframe is None:
        return None
    if await bframe.locator(".rc-doscaptcha-header").count():
        return {"blocked": True}
    target = bframe.locator("#rc-imageselect-target")
    if not await target.count():
        return None
    tiles = target.locator("td")
    n = await tiles.count()
    if n not in (9, 16):
        return None
    desc = bframe.locator(".rc-imageselect-desc-wrapper, .rc-imageselect-desc, .rc-imageselect-desc-no-canonical").first
    prompt = " ".join((await desc.inner_text(timeout=5000)).split())[:200]
    low = prompt.lower()
    note = ""
    for sel in (".rc-imageselect-incorrect-response", ".rc-imageselect-error-select-more",
                ".rc-imageselect-error-dynamic-more", ".rc-imageselect-error-select-something"):
        e = bframe.locator(sel)
        try:
            if await e.count() and await e.first.is_visible():
                note = " ".join((await e.first.inner_text()).split())[:160]
                break
        except Exception:
            pass
    await _tiles_loaded(target)
    img = await target.screenshot(type="jpeg", quality=80, timeout=10000)
    return {"prompt": prompt, "grid": 3 if n == 9 else 4,
            # "Click verify once there are none left": clicked tiles are refilled
            "dynamic": n == 9 and "none left" in low,
            "image": base64.b64encode(img).decode(), "note": note}


async def click_tiles(page, idx, scale):
    tiles = _bframe(page).locator("#rc-imageselect-target td")
    for i in idx:
        await _click_box(await _box(tiles.nth(i)), scale, page=page)
        await asyncio.sleep(random.uniform(0.25, 0.6))


async def press(page, button_id, scale):
    await _click_box(await _box(_bframe(page).locator("#" + button_id)), scale, 0.15, page)


async def _wait_solved(page, secs=SOLVED_WAIT):
    t = 0.0
    while t < secs:
        if await solved(page):
            return True
        await asyncio.sleep(0.5)
        t += 0.5
    return False


# ── Picture-text CAPTCHA ("type the characters you see") ──────────────────
# A text box named like a captcha (ZRA's <input name=captcha>) with a small
# picture next to it (<img id=captcha_id src=/captcha.jpg>). The vault takes a
# screenshot of the picture as it is on screen (fetching it again would get a
# new code), the owner types what it says on their phone, and the vault types
# that into the box with real key events. It does not submit the form: the
# agent does, as with any other field. Main frame only.
TEXT_FIND_JS = r"""() => {
  const RX = /captcha|securimage|kcaptcha/i;
  const NEW = /refresh|reload|change|new|another|regenerate|redraw/i;
  const vis = e => { const r = e.getBoundingClientRect(); if (r.width < 8 || r.height < 8) return false;
    for (let n = e; n && n.nodeType === 1; n = n.parentElement) { const s = getComputedStyle(n);
      if (s.visibility === 'hidden' || s.display === 'none' || +s.opacity === 0) return false; }
    return true; };
  const words = e => [e.id, e.getAttribute('name'), typeof e.className === 'string' ? e.className : '',
    e.getAttribute('placeholder'), e.getAttribute('aria-label'), e.getAttribute('title'),
    e.getAttribute('alt'), e.getAttribute('src')].filter(Boolean).join(' ');
  const pics = [...document.querySelectorAll('img, canvas')].filter(vis);
  for (const e of document.querySelectorAll('input')) {
    if (!['text', 'tel', 'number', 'search'].includes(e.type) || e.disabled || e.readOnly || !vis(e)) continue;
    const label = e.labels ? [...e.labels].map(l => l.innerText).join(' ') : '';
    if (!RX.test(words(e) + ' ' + label)) continue;
    const er = e.getBoundingClientRect();
    let pic = null, best = 1e9;
    for (const m of pics) {
      const r = m.getBoundingClientRect();
      if (r.width < 30 || r.width > 600 || r.height > 300) continue;
      if (/recaptcha|hcaptcha|turnstile/i.test(m.getAttribute('src') || '')) continue;
      const named = RX.test(words(m));
      const d = Math.hypot(r.x + r.width / 2 - er.x - er.width / 2, r.y + r.height / 2 - er.y - er.height / 2);
      if (!named && d > 300) continue;
      const score = d - (named ? 1e6 : 0);
      if (score < best) { best = score; pic = m; }
    }
    if (!pic) continue;
    let again = null, scope = pic.parentElement;
    for (let up = 0; up < 3 && scope && !again; up++, scope = scope.parentElement) {
      for (const c of scope.querySelectorAll('a, button, [role=button], img')) {
        if (c === pic || c.contains(pic) || !vis(c)) continue;
        if (NEW.test(words(c) + ' ' + (c.innerText || ''))) { again = c; break; }
      }
    }
    return [e, pic, again];
  }
  return [];
}"""


async def find_text(page):
    """(input, picture, new-picture control or None) as element handles, or
    None when the page has no picture-text CAPTCHA."""
    h = await page.evaluate_handle(TEXT_FIND_JS)
    try:
        props = await h.get_properties()
        els = [props[k].as_element() if k in props else None for k in ("0", "1", "2")]
    finally:
        await h.dispose()
    if els[0] is None or els[1] is None:
        return None
    return els[0], els[1], els[2]


async def text_present(page):
    try:
        return await find_text(page) is not None
    except Exception:
        return False


async def _hbox(handle):
    await handle.scroll_into_view_if_needed(timeout=5000)
    b = await handle.bounding_box()
    if not b:
        raise RuntimeError("element is not on screen")
    return b


async def _text_picture(img):
    """A JPEG of the CAPTCHA picture as the page shows it."""
    for _ in range(20):                       # a refreshed picture can take a moment to arrive
        try:
            if await img.evaluate("e => e.tagName !== 'IMG' || (e.complete && e.naturalWidth > 0)"):
                break
        except Exception:
            pass
        await asyncio.sleep(0.25)
    await img.scroll_into_view_if_needed(timeout=5000)
    return await img.screenshot(type="jpeg", quality=90, timeout=10000)


def _clean_answer(text):
    return "".join(c for c in str(text or "")[:40] if c >= " " and c != "\x7f").strip()


async def run_text(ws, page, scale, log):
    """The owner reads the picture on their phone and types what it says; the
    vault types it into the CAPTCHA box. Returns entered / unsupported /
    failed / takeover / cancelled / expired / agent_left."""
    async def send(m):
        await ws.send(json.dumps({"t": "captcha", **m}))

    rnd = 1

    async def show(note=""):
        f = await find_text(page)
        if f is None:
            await send({"state": "unsupported", "note": "The CAPTCHA picture is no longer on the page."})
            return "unsupported"
        _, img, again = f
        jpg = await _text_picture(img)
        await send({"state": "text", "round": rnd, "prompt": "Type the characters in the picture",
                    "image": base64.b64encode(jpg).decode(), "refresh": again is not None, "note": note})
        return None

    end = await show()
    if end:
        return end
    async for raw in ws:
        m = json.loads(raw)
        k = m.get("t")
        if k in ("done", "cancelled", "expired", "agent_left"):
            return "cancelled" if k == "done" else k
        if k == "giveup":
            return "takeover"
        if k not in ("answer", "reload"):
            continue
        await send({"state": "working"})
        try:
            f = await find_text(page)
            if f is None:
                raise RuntimeError("the CAPTCHA is gone")
            inp, _, again = f
            if k == "reload":
                note = ""
                if again is None:
                    note = "This page has no button for a new picture."
                else:
                    await _click_box(await _hbox(again), scale, 0.15, page)
                    await asyncio.sleep(1.5)
                    rnd += 1
                end = await show(note)
                if end:
                    return end
                continue
            text = _clean_answer(m.get("text"))
            if not text:
                end = await show("Type the characters first.")
                if end:
                    return end
                continue
            await _click_box(await _hbox(inp), scale, 0.2, page)
            await asyncio.sleep(random.uniform(0.15, 0.3))
            # Type only into the CAPTCHA box: if the click landed elsewhere
            # (an overlay, a moved layout), ctrl+a would select and replace
            # whatever has focus, such as the password field.
            if not await inp.evaluate("e => document.activeElement === e"):
                end = await show("The vault could not reach the CAPTCHA box. Try again.")
                if end:
                    return end
                continue
            await xdo("key", "--clearmodifiers", "ctrl+a")
            await xdo("type", "--delay", "60", "--", text)
            await asyncio.sleep(0.3)
            got = str(await inp.evaluate("e => e.value") or "").strip().casefold()
            cap = int(await inp.evaluate("e => e.maxLength") or -1)
            want = text.casefold()[:cap] if cap > 0 else text.casefold()
            if got != want:
                end = await show("The answer did not go into the page. Try again.")
                if end:
                    return end
                continue
            await send({"state": "entered"})
            return "entered"
        except Exception as e:
            log("text captcha step failed:", type(e).__name__, str(e)[:200])
            try:
                end = await show("That did not work. Try again.")
            except Exception:
                end = "failed"
            if end:
                return end
    return "agent_left"


async def start(page, scale):
    """Click the checkbox. Returns "solved" (no puzzle was needed), "puzzle",
    "text" (a picture-text CAPTCHA, see run_text) or "no_captcha"."""
    # The widget's iframe can attach a few seconds after page load, so wait
    # for it before telling the agent there is no reCAPTCHA here.
    for _ in range(20):
        if await present(page):
            break
        if await text_present(page):
            return "text"
        await asyncio.sleep(0.5)
    if not await present(page):
        return "no_captcha"
    if await solved(page):
        return "solved"
    if not await _puzzle_open(page):
        await click_checkbox(page, scale)
    for _ in range(20):
        await asyncio.sleep(0.5)
        if await solved(page):
            return "solved"
        if await _puzzle_open(page):
            await asyncio.sleep(1.0)         # let the pictures load
            return "puzzle"
    return "solved" if await solved(page) else "puzzle"


async def run(ws, page, scale, log, mode="puzzle"):
    """Work through the puzzle with the owner over an open relay websocket.
    Returns solved / failed / blocked / unsupported / takeover / cancelled /
    expired / agent_left (entered for a picture-text CAPTCHA)."""
    if mode == "text":
        return await run_text(ws, page, scale, log)

    async def send(m):
        await ws.send(json.dumps({"t": "captcha", **m}))

    rnd, verifies = 1, 0

    async def show(note=""):
        # On a slow container network the challenge frame can be detected as
        # visible before its tiles render, so retry before giving up.
        p, why = None, ""
        for _ in range(12):                      # ~6 s
            p = await read_puzzle(page)
            if p is not None:
                break
            await asyncio.sleep(0.5)
        if p is None:
            # Log what the challenge frame held so this is diagnosable.
            try:
                _, bframe = frames(page)
                if bframe is None:
                    why = "no challenge frame"
                else:
                    counts = []
                    for sel in ("#rc-imageselect-target", ".rc-doscaptcha-header", "td"):
                        try:
                            counts.append(f"{sel}={await bframe.locator(sel).count()}")
                        except Exception as e:
                            counts.append(f"{sel}=ERR:{str(e)[:40]}")
                    body = " ".join((await bframe.locator("body").inner_text(timeout=2000)).split())[:200]
                    why = f"{bframe.url.split('?')[0]} {' '.join(counts)} body={body!r}"
            except Exception as e:
                why = f"probe failed: {e}"
            print(f"[captcha] unsupported challenge: {why}", flush=True)
            await send({"state": "unsupported", "note": "This puzzle has no pictures to tap."})
            return "unsupported"
        if p.get("blocked"):
            await send({"state": "blocked", "note": "Google is refusing puzzles from this browser for now."})
            return "blocked"
        await send({"state": "puzzle", "round": rnd, **p, "note": p["note"] or note})
        return None

    end = await show()
    if end:
        return end
    async for raw in ws:
        m = json.loads(raw)
        k = m.get("t")
        if k in ("done", "cancelled", "expired", "agent_left"):
            return "cancelled" if k == "done" else k   # the owner never "finishes" a card by hand
        if k == "giveup":
            return "takeover"
        if k not in ("tiles", "reload"):
            continue
        await send({"state": "working"})
        try:
            if k == "reload":
                await press(page, "recaptcha-reload-button", scale)
                await asyncio.sleep(2.0)
                rnd += 1
                note = ""
            else:
                grid = 16 if await _bframe(page).locator("#rc-imageselect-target td").count() == 16 else 9
                idx = sorted({int(i) for i in m.get("tiles", []) if isinstance(i, (int, float)) and 0 <= int(i) < grid})
                await click_tiles(page, idx, scale)
                note = ""
                if m.get("verify", True):
                    await asyncio.sleep(random.uniform(0.3, 0.7))
                    await press(page, "recaptcha-verify-button", scale)
                    verifies += 1
                    if await _wait_solved(page):
                        await send({"state": "solved"})
                        return "solved"
                    if verifies >= MAX_VERIFY:
                        await send({"state": "failed", "note": "Too many rounds. Try a full take over instead."})
                        return "failed"
                    rnd += 1
                else:
                    await asyncio.sleep(4.0)    # refilled tiles fade in
            if await solved(page):
                await send({"state": "solved"})
                return "solved"
            if not await _puzzle_open(page):
                # the puzzle closed without the tick (it timed out): open a fresh one
                await click_checkbox(page, scale)
                await asyncio.sleep(2.5)
                if await solved(page):
                    await send({"state": "solved"})
                    return "solved"
            end = await show(note)
            if end:
                return end
        except Exception as e:
            log("captcha step failed:", type(e).__name__, str(e)[:200])
            if await solved(page):
                await send({"state": "solved"})
                return "solved"
            try:
                end = await show("That did not work. Try again.")
            except Exception:
                end = "failed"
            if end:
                return end
    return "agent_left"
