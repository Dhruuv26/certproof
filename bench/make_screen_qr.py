"""Laptop-screen page for the real-device scan test: shows one QR at a time at a calibrated physical size, for each
error-correction level and size. The QR holds a real certificate from a 10,000-certificate batch (337 bytes).
Open the generated bench/screen_qr.html on the laptop, calibrate, then scan with the phone's self-test page."""
import json, pathlib, segno
HERE = pathlib.Path(__file__).parent
fx = json.loads((HERE.parent / "verifier" / "selftest" / "fixture.json").read_text(encoding="utf-8"))
data = bytes.fromhex(fx["scan_payload_hex"])
svgs = {}
for ecc in "LMQ":
    q = segno.make(data, mode="byte", error=ecc.lower(), micro=False, boost_error=False, encoding=None)
    svgs[ecc] = {"version": q.version, "svg": q.svg_inline(scale=1, border=4, dark="#000", light="#fff", omitsize=True)}
page = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>KVIT scan test: laptop screen</title>
<style>body{margin:0;font:16px/1.5 system-ui,sans-serif;background:#F4F0E6;color:#1B1A17}main{max-width:46rem;margin:0 auto;padding:24px}
h1{font:500 28px Georgia,serif;margin:0 0 8px}.bar{height:14px;background:#1B1A17;margin:8px 0}.row{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin:12px 0}
button,input{font:inherit;min-height:44px;padding:0 14px}button{border:1px solid #1B1A17;background:#1F4D3A;color:#F4F0E6;cursor:pointer}input{width:7rem}
#label{font:600 22px ui-monospace,monospace}#stage{background:#fff;display:inline-block;line-height:0;margin:16px 0}#stage svg{display:block;width:100%;height:100%}
.small{font-size:14px;color:#55503F}</style></head><body><main>
<h1>Scan test: laptop screen</h1>
<p class="small">1. Calibrate: lay a ruler on the black bar and enter how many millimetres it really measures. 2. Open the self-test page on the phone. 3. For each variant, arm the timer on the phone, then point the camera at the code from about 25 cm. Space or the arrow keys change the variant.</p>
<div class="bar" id="bar"></div>
<div class="row"><label>Bar measures (mm) <input id="meas" type="number" value="100" min="30" max="400" step="0.5"></label><span class="small">(it is drawn as 100 mm nominal)</span></div>
<div class="row"><button id="prev" type="button">Previous</button><button id="next" type="button">Next</button><span id="label"></span></div>
<div id="stage"></div><p class="small" id="info"></p>
<script>
const SVG = __SVGS__, ECC = ["L","M","Q"], SIZES = [20,30,44,60];
const variants = ECC.flatMap(e => SIZES.map(s => ({ecc:e, mm:s})));
let i = 1 * SIZES.length + 2;                                   // start at ECC M, 44 mm (the certificate default)
const $ = id => document.getElementById(id);
function scale(){ return 100 / (parseFloat($("meas").value) || 100); }
function draw(){
  const v = variants[i], q = SVG[v.ecc], box = v.mm * scale();    // quiet zone is inside the box, as on the certificate
  $("bar").style.width = "100mm"; $("stage").style.width = box + "mm"; $("stage").style.height = box + "mm"; $("stage").innerHTML = q.svg;
  const modules = 17 + 4 * q.version + 8;
  $("label").textContent = "ECC " + v.ecc + " · " + v.mm + " mm";
  $("info").textContent = "QR version " + q.version + " (" + (modules - 8) + " modules): each module is about " + (v.mm / modules).toFixed(2) + " mm. Variant " + (i+1) + " of " + variants.length + ".";
}
$("prev").onclick = () => { i = (i + variants.length - 1) % variants.length; draw(); };
$("next").onclick = () => { i = (i + 1) % variants.length; draw(); };
$("meas").oninput = draw;
addEventListener("keydown", e => { if (e.key === "ArrowRight" || e.key === " ") { e.preventDefault(); $("next").click(); } else if (e.key === "ArrowLeft") $("prev").click(); });
draw();
</script></main></body></html>"""
(HERE / "screen_qr.html").write_text(page.replace("__SVGS__", json.dumps(svgs)), encoding="utf-8", newline="\n")
print("wrote bench/screen_qr.html; QR versions:", {k: v["version"] for k, v in svgs.items()})
