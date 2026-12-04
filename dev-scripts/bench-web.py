#!/usr/bin/env python3
r"""Benchmark Utilities and Calculator on iPhone 3G iOS 4.2.1 (8C148).

Install Playwright and Pillow in a virtual environment and install Chromium.
Serve an existing Cupertab web build over loopback HTTP and supply your own
firmware and local key file. Use --browser for a different Chromium binary.

    python dev-scripts/bench-web.py --ipsw /path/to/firmware.ipsw \
        --key-file /path/to/rootfs.key --output /tmp/results.json

Preparation seeds a disposable browser profile and captures reference screens.
Every measured full boot uses warm firmware caches. Restore samples must show
a successful restore in the emulator log. Interaction times start at pointer
release. Sampling the canvas adds overhead, so compare runs that use this
same harness, browser and renderer.
"""

import argparse
from base64 import b64decode
from io import BytesIO
import json
from pathlib import Path
import platform
import re
from shutil import which
from statistics import median
from time import monotonic
from urllib.parse import urlsplit

from PIL import Image, ImageChops, ImageStat
from playwright.sync_api import sync_playwright


FULL_BOOT = "off"
RESTORE = "restore"
UNLOCK_START = (0.18, 0.90)
UNLOCK_END = (0.88, 0.90)
DISMISS = (0.50, 0.69)
UTILITIES = (0.38, 0.49)
CALCULATOR = (0.38, 0.74)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default="http://127.0.0.1:8000/")
    parser.add_argument("--ipsw", type=Path, required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--browser", default="chromium")
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--throttles", type=int, nargs="+", default=[1, 4])
    options = parser.parse_args()
    address = urlsplit(options.url)
    if address.scheme != "http" or address.hostname not in ("127.0.0.1", "localhost", "::1") or address.query or address.fragment:
        parser.error("--url must be a loopback HTTP build without query parameters")
    if options.samples < 1 or min(options.throttles) < 1:
        parser.error("sample count and CPU throttle must be positive")
    return options


def distance(left, right):
    return sum(ImageStat.Stat(ImageChops.difference(left, right)).mean) / 3


def frame(cdp, box):
    shot = cdp.send("Page.captureScreenshot", {"format": "png", "clip": {**box, "scale": 1}})
    with Image.open(BytesIO(b64decode(shot["data"]))) as image:
        # Exclude the changing status bar and shrink to reduce pixel noise.
        return image.convert("RGB").crop((0, 24, 320, 460)).resize((80, 109))


def point(box, xy):
    return box["x"] + box["width"] * xy[0], box["y"] + box["height"] * xy[1]


def tap(page, box, xy):
    page.mouse.move(*point(box, xy))
    page.mouse.down()
    page.wait_for_timeout(100)
    start = monotonic()
    page.mouse.up()
    return start


def unlock(page, box):
    page.mouse.move(*point(box, UNLOCK_START))
    page.mouse.down()
    page.mouse.move(*point(box, UNLOCK_END), steps=12)
    start = monotonic()
    page.mouse.up()
    return start


def transition(page, cdp, box, start, previous, expected, name):
    first = None
    stable = None
    while monotonic() - start < 40:
        current = frame(cdp, box)
        now = monotonic()
        if first is None and distance(previous, current) > 2.5:
            first = now
        if first is not None and distance(expected, current) < 4:
            if stable is None or distance(stable[1], current) > 1:
                stable = (now, current)
            elif now - stable[0] >= 0.22:
                return {"first_s": round(first - start, 3), "settled_s": round(stable[0] - start, 3)}
        else:
            stable = None
        page.wait_for_timeout(80)
    raise RuntimeError(f"{name} did not settle on the expected screen")


def wait_for_page_state(page, ready, timeout):
    # The web recovery screen means this sample cannot reach the expected
    # state. Older builds do not have a separate reload button.
    page.wait_for_function(
        f"() => ({ready}) || document.querySelector('#reload:not([hidden])')",
        timeout=timeout,
    )
    if page.locator("#reload").is_visible():
        raise RuntimeError(page.locator("#status").inner_text())


def boot(page, cdp, url, ipsw, key, mode, throttle):
    cdp.send("Emulation.setCPUThrottlingRate", {"rate": 1})
    page.goto(f"{url}?snapshot={mode}", wait_until="load")
    wait_for_page_state(page, "!document.getElementById('ipsw').disabled", timeout=60_000)
    page.locator("#rootfs-key").fill(key)
    cdp.send("Emulation.setCPUThrottlingRate", {"rate": throttle})
    start = monotonic()
    page.locator("#ipsw").set_input_files(ipsw)
    wait_for_page_state(
        page,
        "document.getElementById('status').textContent.startsWith('Running ')",
        timeout=150_000,
    )
    seconds = monotonic() - start
    box = page.locator("#canvas").bounding_box()
    if box is None or (box["width"], box["height"]) != (320, 480):
        raise RuntimeError("unexpected iPhone canvas size")
    return round(seconds, 3), box


def wait_for_storage(page, check, message):
    deadline = monotonic() + 60
    while monotonic() < deadline:
        if page.evaluate(check):
            return
        page.wait_for_timeout(250)
    raise RuntimeError(message)


def calibrate(page, cdp, url, ipsw, key):
    _, box = boot(page, cdp, url, ipsw, key, FULL_BOOT, 1)
    page.wait_for_timeout(400)
    unlock(page, box)
    page.wait_for_timeout(2400)
    tap(page, box, DISMISS)
    page.wait_for_timeout(950)
    home = frame(cdp, box)
    tap(page, box, UTILITIES)
    page.wait_for_timeout(5000)
    folder = frame(cdp, box)
    tap(page, box, CALCULATOR)
    page.wait_for_timeout(5000)
    calculator = frame(cdp, box)
    if min(distance(home, folder), distance(folder, calculator)) <= 5:
        raise RuntimeError("calibration did not show distinct Home, Utilities and Calculator screens")
    wait_for_storage(
        page,
        """async () => {
          const cache = await caches.open('touchHLE-web-rootfs-v1');
          return Boolean(await cache.match('data-partition-v2'));
        }""",
        "the first boot did not save its data partition",
    )
    return home, folder, calculator


def copy_fixture(page, save):
    page.evaluate(
        """async (save) => {
          const fixture = await caches.open('cupertab-benchmark-fixture');
          for (const [cacheName, path] of [
            ['touchHLE-web-rootfs-v1', 'data-partition-v2'],
            ['touchHLE-web-snapshot-v1', 'snapshot-v1'],
          ]) {
            const cache = await caches.open(cacheName);
            const source = save ? cache : fixture;
            const destination = save ? fixture : cache;
            const entry = await source.match(path);
            if (!entry) throw new Error('Missing cached entry: ' + path);
            await destination.put(path, entry);
          }
        }""",
        save,
    )


def seed_snapshot(page, cdp, url, ipsw, key):
    boot(page, cdp, url, ipsw, key, "save", 1)
    wait_for_storage(
        page,
        """async () => {
          const snapshot = await (await caches.open('touchHLE-web-snapshot-v1')).match('snapshot-v1');
          const disk = await (await caches.open('touchHLE-web-rootfs-v1')).match('data-partition-v2');
          if (!snapshot || !disk) return false;
          const digest = await crypto.subtle.digest('SHA-256', await disk.arrayBuffer());
          const hex = Array.from(new Uint8Array(digest), x => x.toString(16).padStart(2, '0')).join('');
          return snapshot.headers.get('X-TouchHLE-Snapshot-Data') === hex;
        }""",
        "the lock-screen snapshot did not match the saved data partition",
    )
    copy_fixture(page, save=True)


def measure(page, cdp, url, ipsw, key, mode, throttle, screens):
    lock, box = boot(page, cdp, url, ipsw, key, mode, throttle)
    previous = frame(cdp, box)
    home = transition(page, cdp, box, unlock(page, box), previous, screens[0], "Home")
    previous = frame(cdp, box)
    folder = transition(page, cdp, box, tap(page, box, UTILITIES), previous, screens[1], "Utilities")
    previous = frame(cdp, box)
    calculator = transition(page, cdp, box, tap(page, box, CALCULATOR), previous, screens[2], "Calculator")
    log = page.locator("#log").inner_text()
    restored = bool(re.search(r"snapshot: restored \d+ MiB", log))
    if restored != (mode == RESTORE):
        raise RuntimeError("actual boot path did not match the requested snapshot mode")
    return {
        "mode": "restore" if restored else "warm_full_boot",
        "throttle": throttle,
        "lock_s": lock,
        "home": home,
        "folder": folder,
        "calculator": calculator,
    }


def main():
    options = arguments()
    url = options.url.rstrip("/") + "/"
    key = options.key_file.read_text().strip()
    if not re.fullmatch(r"[0-9a-fA-F]{72}", key):
        raise ValueError("the key file must contain 72 hexadecimal digits")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=which(options.browser) or options.browser,
            args=["--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"],
        )
        context = browser.new_context(viewport={"width": 1000, "height": 1000}, device_scale_factor=1)
        page = context.new_page()
        cdp = context.new_cdp_session(page)
        print("Preparing cache and reference screens", flush=True)
        screens = calibrate(page, cdp, url, options.ipsw, key)
        print("Saving a matched lock-screen snapshot", flush=True)
        seed_snapshot(page, cdp, url, options.ipsw, key)

        data = {
            "browser": browser.version,
            "platform": platform.platform(),
            "renderer": "SwiftShader",
            "build": page.evaluate("build"),
            "samples": [],
        }
        for sample in range(options.samples):
            for throttle in options.throttles:
                for mode in (FULL_BOOT, RESTORE):
                    page.close()
                    page = context.new_page()
                    page.goto(url + "cupertab-favicon-32.png")
                    copy_fixture(page, save=False)
                    cdp = context.new_cdp_session(page)
                    row = measure(page, cdp, url, options.ipsw, key, mode, throttle, screens)
                    row["sample"] = sample + 1
                    print(json.dumps(row), flush=True)
                    data["samples"].append(row)
                    options.output.write_text(json.dumps(data, indent=2) + "\n")

        for throttle in options.throttles:
            for mode in ("warm_full_boot", "restore"):
                rows = [row for row in data["samples"] if row["mode"] == mode and row["throttle"] == throttle]
                print(f"{throttle}x {mode}: folder {median(row['folder']['settled_s'] for row in rows):.3f} s, "
                      f"Calculator {median(row['calculator']['settled_s'] for row in rows):.3f} s")


if __name__ == "__main__":
    main()
