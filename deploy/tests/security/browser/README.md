# Browser check through the test proxy

Run on a disposable Linux test station with the installed client and a synthetic site. Use two different, existing local test readers with generated passwords and ordinary local sign-in enabled. Do not use production accounts or a personal browser profile.

Use the real test proxy and the approved test CA. Give the fixture an HTTPS origin under the reserved .test domain. The browser must trust that origin and the proxy must verify the installed API. Start an isolated [W3C WebDriver](https://www.w3.org/TR/webdriver2/) on loopback with a fresh disposable browser profile. Disable driver request logging, tracing, password saving and screen capture. Use the same driver for the two consecutive sign-ins. Keep the approved browser, driver and image versions with the evidence.

Use a new unbuffered access log dedicated to the exercise. Capture one JSON object per line with exactly these five fields.

| Field | Observation |
|---|---|
| method | HTTP method |
| path | Original request target including any query string, before route normalization |
| status | Numeric response status |
| cache | Response Cache-Control value |
| referrer | Incoming Referer field, empty or null when absent |

Do not log bodies, cookies, authorization headers or peer credentials. Restrict access to all test output. The driver requires a complete log, including the initial navigation and the refresh after each sign-out.

Supply a mode 0400 or 0600 regular settings file owned by the test operator. Set `synthetic` to true. Use `profile` equal to compose or helm, `revision` equal to the full commit ID, `deployment` equal to the 64-character approved profile digest, and `origin` equal to the HTTPS origin without a trailing slash. Supply `identities` as two records each containing a distinct `name` and an absolute `password_file`. Use lowercase fixture names of 8 to 48 characters and private password files holding 16 to 128 printable ASCII characters. Keep credentials outside the checkout.

```sh
python3 -B deploy/tests/security/browser/exercise.py "$settings" "$proxy_log" \
  --browser "$browser" --port "$webdriver_port"
```

Choose chrome or firefox. The test visits a retired fragment, checks the cleaned URL, signs in and verifies the visible account, signs out and refreshes, then repeats as the other user in the same tab. It requires the expected public paths, challenge, sign-in, authorization and denial counts, no-store responses and absent referrers. It checks the complete proxy log for the fixture markers. Only aggregate counts, timing and digests go to standard output. Retain the protected raw evidence for independent review. This run supplements the transport cases for stale replies, refusals and capability changes. The offline log tests cannot certify the browser.
