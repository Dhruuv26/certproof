# Week 5 checkpoint: airplane-mode test on Android Brave

You need: the laptop, the phone, a USB cable, `adb` (Android platform-tools), Node 22, Python 3.12.

## 1. Build a demo site on the laptop

**Windows (PowerShell)**
```
cd issuer
python -m venv .venv
.venv\Scripts\Activate.ps1            # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
python tools\make_e2e_site.py C:\certproof-demo      # makes a new root key each run; demo PDFs go to C:\certproof-demo\ws\out\
cd ..\verifier
npm install
$env:VITE_ROOT_PUB = (Get-Content C:\certproof-demo\cases.json | ConvertFrom-Json).root_pub   # reads the key from the file: no copy-paste
$env:BUNDLE_SRC = "C:\certproof-demo\bundle"
npm run build
npx vite preview --host 127.0.0.1 --port 4173 --strictPort
```

**macOS / Linux**
```
cd issuer
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python tools/make_e2e_site.py /tmp/e2e             # makes a new root key each run; demo PDFs go to /tmp/e2e/ws/out/
cd ../verifier && npm install
VITE_ROOT_PUB=$(python3 -c "import json;print(json.load(open('/tmp/e2e/cases.json'))['root_pub'])") BUNDLE_SRC=/tmp/e2e/bundle npm run build
npx vite preview --host 127.0.0.1 --port 4173 --strictPort
```
The demo PDFs are in `<demo folder>/ws/out/B001/pdf` and `B002/pdf`. Open one on the laptop screen at 100% zoom.
The build must use the root key from the SAME run that made the bundle, which is why the key is read from `cases.json`. If you run the script again, rebuild.
(Below, `<demo folder>` means `C:\certproof-demo` or `/tmp/e2e`.)

`--host 127.0.0.1` matters on Windows: without it Vite can listen only on IPv6, `adb reverse` connects over IPv4, and the phone shows
"This page isn't working". Before touching the phone, open `http://127.0.0.1:4173` in a laptop browser: it must show the app.

## 2. Connect the phone
Phone: Settings > Developer options > USB debugging on. Then:
```
adb devices                      # the phone must be listed
adb reverse tcp:4173 tcp:4173    # phone's localhost:4173 now reaches the laptop
```
In Brave on the phone open `http://localhost:4173`. localhost counts as a secure context, so the camera and service worker work.
Wait for the line "Data checked today". Then use Brave's menu > Add to Home screen / Install.

## 3. Cut every connection to the laptop
First, while still connected: reload the page until the status line says **"Ready for offline use"** and the "Build ..." line at
the bottom shows the time of your latest build. (After a rebuild you need two reloads: the first shows the old copy while the new one installs.)
Always use the same address, `http://localhost:4173`: `127.0.0.1` and `localhost` are different sites with separate storage.

`adb reverse` goes over USB, so airplane mode alone would NOT prove anything. Do all of these:
1. Stop `vite preview` (Ctrl+C) on the laptop.
2. `adb reverse --remove-all`.
3. Turn on airplane mode (Wi-Fi off). You can leave the USB cable plugged in for debugging; it is not used by the app once the reverse is removed.
4. Force-close Brave. Open `http://localhost:4173` in a normal Brave tab first (before trying the installed icon). It must load and say "Offline".

(An earlier build failed here: the service worker did not match the page's script and stylesheet requests, and this only showed on a
cold start with the server gone. Fixed in the build stamped after 12 Dec 2026; make sure the stamp on your phone is newer than that.)

If the page is blank or shows a message, keep the cable plugged in and open `chrome://inspect/#devices` in Chrome (or `edge://inspect`) on the laptop,
click **inspect** under the Brave tab, and send me a screenshot of the Console and of Application > Service Workers / Cache Storage.

## 4. Expected results (scan from the laptop screen, or paste the code)
| Certificate | Expected |
|---|---|
| `B001/pdf/KV22CS0001.pdf` (signed by the first key) | VALID |
| `B002/pdf/KV22CS0100.pdf` (signed by the rotated key) | VALID |
| `B001/pdf/KV22CS0002.pdf` | REVOKED |
| `B002/pdf/KV22CS0105.pdf` | VALID (revoked only in the newer list) |

## 5. Update path (optional, needs the connection back)
Copy `<demo folder>/revoked-v2.bin` over `verifier/dist/bundle/revoked.bin`, restart `vite preview`, `adb reverse tcp:4173 tcp:4173`,
tap "Check for updates". `KV22CS0105` should now show REVOKED.

## 6. Please send me
- Brave version (Brave menu > Settings > About Brave) and Android version.
- The "Checked in N ms" value on a few results.
- Whether the install option appeared, whether the camera asked for permission, and how quickly the QR was read at arm's length.
- Anything that failed, with the exact text on screen.
