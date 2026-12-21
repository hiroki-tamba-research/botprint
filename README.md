# Botprint

Block bots in about 10 lines of code. No CAPTCHAs, no friction for real
customers.

Botprint is a small bot-detection tool: a dependency-free browser snippet
collects signals that distinguish real visitors from automated browsers,
and a zero-dependency Node server scores them and returns a verdict your
checkout (or login, or signup form) can act on.

```js
const verdict = await (await Botprint.load({ endpoint: "/v1/check" })).check();
if (verdict.bot === "bad") return blockOrder(verdict);
```

## The 10-line integration

```html
<script src="/botprint.js"></script>
<script>
  const bpPromise = Botprint.load({ endpoint: "/v1/check" });
  document.querySelector("#checkout").addEventListener("submit", async (e) => {
    e.preventDefault();
    const verdict = await (await bpPromise).check();
    if (verdict.bot === "bad") return blockOrder(verdict);
    placeOrder(verdict);
  });
</script>
```

The verdict object:

```json
{
  "botScore": 100,
  "bot": "bad",
  "confidence": 0.92,
  "visitorId": "c7bf1440206c38206ec3afb00ee86670",
  "reasons": [
    { "rule": "webdriver", "weight": 45, "detail": "navigator.webdriver is true" }
  ]
}
```

`bot` is `"good"`, `"suspicious"` (step up: extra verification, review),
or `"bad"` (block). `reasons` names every rule that fired, so a blocked
customer dispute can be answered with evidence, not a shrug.

## Run it

Requires Node 20+. There are no npm dependencies to install.

```bash
npm start          # server + demo on http://localhost:3210
npm test           # 46 tests, node:test, no framework install
```

Open http://localhost:3210 for the demo checkout. Press Pay to see a
live verdict for your own browser, or tick **Simulate bot** to watch a
doctored headless profile get blocked.

## How scoring works

The client collects: `navigator.webdriver`, user agent and client
hints, languages, platform, hardware concurrency, device memory,
screen/window geometry, timezone, a canvas fingerprint hash, WebGL
vendor/renderer and hash, an audio fingerprint hash, a font probe,
plugin/mimeType counts, touch support, `window.chrome` presence,
automation artifacts (PhantomJS, Nightmare, Selenium, ChromeDriver
`$cdc_` properties), and passive interaction timing.

The server adds its own observations (User-Agent and Accept-Language
headers, socket IP) and applies weighted rules. No single client signal
is trusted: the score accumulates evidence, and blocking requires
converging tells.

| Rule | Weight | Why it matters |
| --- | ---: | --- |
| `webdriver` | 45 | The spec'd automation flag. Strong, but one flag alone only reaches "suspicious". |
| `automation_artifacts` | 40 | Framework leftovers (`_phantom`, `__nightmare`, `$cdc_`, ...) that survive webdriver-hiding. |
| `headless_user_agent` | 35 | UA names a headless/automation runtime (HeadlessChrome, PhantomJS, curl, ...). |
| `software_renderer` | 30 | SwiftShader/llvmpipe: pixels drawn by CPU emulation, the headless default. |
| `canvas_baseline_match` | 25 | Canvas hash equals a known headless-stack baseline (`server/baselines.json`). |
| `ua_platform_mismatch` | 25 | UA claims one OS family, platform/client-hints report another. Spoofed UAs forget the platform. |
| `ua_header_mismatch` | 20 | `navigator.userAgent` differs from the header the server received. |
| `screen_geometry_impossible` | 20 | Zero dimensions, or a window larger than its screen. |
| `languages_missing` | 15 | Empty `navigator.languages`; minimal automation profiles ship none. |
| `plugins_missing_desktop` | 15 | Desktop UA with zero plugins (mobile UAs exempt). |
| `chrome_object_missing` | 15 | Chrome UA without `window.chrome`. |
| `accept_language_missing` | 10 | Client claims languages but sends no Accept-Language header. |
| `webgl_missing` | 10 | No WebGL context at all. |
| `fonts_sparse` | 10 | Desktop UA matching at most one probe font; bot containers ship few fonts. |
| `timezone_language_mismatch` | 8 | Soft heuristic (travel and VPNs exist); can never block alone. |
| `no_interaction` | 8 | Soft: no pointer/key/touch activity in a 3s+ observation window. |
| `interaction_too_fast` | 8 | Soft: first keypress within 50ms of load. |
| `hardware_concurrency_missing` | 5 | Every shipping browser reports at least one core. |

Verdicts: score ≥ 60 → `bad`, ≥ 30 → `suspicious`, otherwise `good`.
`confidence` (0-1) reports how much of the expected signal surface was
readable, so thin evidence reads as thin evidence in either direction.
`visitorId` is a SHA-256 hash of the stable signal subset (canvas/WebGL/
audio hashes, platform, screen, timezone, cores, primary language,
fonts), stable across visits from the same browser.

Server hardening: request bodies are capped at 64 KB (413 beyond),
malformed JSON returns 400, and the scorer is a pure function that
cannot throw on garbage input. The test suite covers all of these.

## Privacy

- Fingerprintable data (canvas pixels, audio samples) is hashed in the
  browser; raw values never leave the device.
- No cookies, no localStorage, no storage of any kind. The server
  computes the verdict and keeps nothing per visitor.
- Signals describe the browser, not the person: no names, emails, or
  form contents are collected.
- `visitorId` is a one-way hash of browser characteristics, useful for
  recognizing a returning browser, useless for identifying a human.

## Limitations

- Client signals can be spoofed. A determined bot with a real browser,
  a residential IP, and careful signal hygiene can look clean. Botprint
  is a signal layer that raises the cost of automation and catches
  commodity bots; it is not proof of humanity. Pair it with rate
  limiting and, for high-value actions, step-up verification on
  `suspicious`.
- The canvas baseline list ships with illustrative seed values. In
  production, build your own: cluster the canvas hashes of visitors you
  have independently confirmed as bots.
- Soft rules (timezone/language, interaction timing) are heuristics
  with real false-positive stories (travel, VPNs, fast humans). They
  are weighted so they can never block alone; keep it that way.
- IP reputation, TLS fingerprinting, and behavioral biometrics are out
  of scope for this build.

## AI-use disclosure

AI coding assistants were used to write the code and tests for this
project. The entrant reviewed the code and can explain every rule. The
runtime uses no AI and makes no external network calls.

## Layout

```
client/botprint.js   browser snippet (vanilla JS, no dependencies)
server/server.js     node:http server (zero dependencies)
server/scoring.js    weighted rule engine (pure, unit-tested)
server/baselines.json known-headless canvas hashes
demo/index.html      demo checkout served at /
tests/               node:test suites + synthetic fixtures
demo.txt             verification transcript (tests + curl checks)
```
