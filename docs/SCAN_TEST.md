# Real-device tests: speed and scan reliability on your phone

The simulated scan results are in `docs/BENCHMARKS.md`. This page is how to measure the **real** thing without a printer: your phone's camera
reading a QR code from your laptop screen at several error-correction levels and sizes, and your phone's actual verification speed.
A screen is not paper (backlit, possible moire, glare), so report these as "screen to phone" results.

## 1. Build the self-test page (Windows PowerShell)
```
cd verifier
$env:VITE_ROOT_PUB = (Get-Content C:\certproof-demo\cases.json | ConvertFrom-Json).root_pub   # any 64-hex value works; the self-test uses its own test key
$env:BUNDLE_SRC = "C:\certproof-demo\bundle"
$env:VITE_SELFTEST = "1"
npm run build
npx vite preview --host 127.0.0.1 --port 4173 --strictPort
```
In a second window: `adb reverse tcp:4173 tcp:4173`. On the phone (Brave): open `http://localhost:4173/selftest.html`.

## 2. Speed (2 minutes)
Tap **Run speed test**. It times 3,000 full verifications (signature included) of certificates from a 10,000-certificate batch.
Tap **Copy results**, paste into a new file `bench/results/latency_phone.json` on the laptop (for example by sending it to yourself), then
`python bench/make_charts.py` and `python bench/make_report.py`. Also write down the phone model, Android version and Brave version.

## 3. Scan reliability (about 15 minutes)
1. On the laptop open `bench/screen_qr.html` (it is already generated). Set the laptop brightness to about 70% and turn off any night-light or colour filter.
2. **Calibrate:** lay a ruler on the black bar and type how many millimetres it really measures. The code sizes are then physically correct.
3. On the phone tap **Open camera**. Keep it open for the whole session.
4. For each of the 12 variants (ECC L, M, Q at 20, 30, 44 and 60 mm; Space or the arrow keys change the variant on the laptop):
   choose the same variant in the phone's drop-down, tap **Arm timer**, and bring the phone to a comfortable reading distance, the way you would scan a certificate.
   When it reads, the page logs the time. If nothing reads within about 5 seconds, tap **Could not read it**. Do **5 trials per variant** (60 in total).
5. Tap **Copy as CSV**, save it as `bench/results/scan_screen.csv`, then run `python bench/scan_screen_summary.py`. It prints a table and writes `bench/charts/08-scan-screen.png`.

Please tell me: the phone model, the distance you naturally used, and anything odd (glare, autofocus hunting, moire patterns).
The 20 mm variants are expected to fail on a screen (each module is about 0.2 mm, close to one laptop pixel); they show where the limit is.
If you ever get access to a printer, the same procedure works with the certificates printed at 100% scale.
