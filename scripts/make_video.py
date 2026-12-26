"""Render Perisai UCAN demo video from PIL slides + real screenshots + ffmpeg (~80s, captioned)."""
import pathlib, subprocess, textwrap
from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parents[1]
W, H = 1280, 720
PAPER, INK, MUT, TEAL, BRASS, CARD, LINE, STAMP = (244,239,227),(20,32,30),(92,107,100),(10,74,78),(185,138,46),(255,253,244),(221,211,186),(179,55,42)
FB = "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf"
FR = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FM = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
def f(p, s): return ImageFont.truetype(p, s)

SCENES = [
 (9,  "title", "Perisai UCAN", "Never hand an agent your keys.\nDelegate a slice. Revoke it in one stamp."),
 (12, "text", "The gap (RFP 3)", "Agents pay for storage for users — today that means a private key\nor an unlimited approval. UCAN fixes it, but wallets can't sign it\nreadably, Receipts are unfinished, and libraries drift."),
 (12, "shot", "Delegate, then attenuate", "Owner signs EIP-712: 50 USDFC, 7 days, two providers.\nAgent narrows worker to 5 USDFC, 1 day, one provider."),
 (12, "text", "Pay inside the cap", "Worker pays 2 USDFC (simulated service).\nSigned Receipt issued, hash-chained. Cumulative 2 / 5."),
 (11, "text", "Overspend? Rejected.", "Cumulative 6 > attenuated cap 5.\nWidening any dimension — spend, expiry, resource,\nability, allowlist — invalidates the chain."),
 (11, "text", "Revoke in one stamp", "Owner revokes the root. The whole tree below dies.\nNo key rotation. No approval hunting."),
 (13, "text", "Proof + the ask", "19/19 tests · zero dependencies · deterministic interop vectors\nEIP-712 codec + Receipt loop + reference flow: done.\nAsk: $32,000 USDC · 4 milestones · WebAuthn, cross-library\nvectors, Filecoin Pay testnet."),
]

def slide(kind, title, body):
    img = Image.new("RGB", (W, H), PAPER); d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 10], fill=TEAL)
    logo = Image.open(ROOT / "assets/logo.png").convert("RGBA").resize((150, 150), Image.LANCZOS)
    img.paste(logo, (W - 190, 36), logo)
    d.text((70, 60), "FILECOIN PGF · R&D RFP 3", font=f(FR, 24), fill=BRASS)
    y = 120
    for line in textwrap.wrap(title, 30):
        d.text((70, y), line, font=f(FB, 58), fill=INK); y += 70
    y += 18
    for para in body.split("\n"):
        d.text((70, y), para, font=f(FR, 30), fill=(51, 65, 60)); y += 44
    if kind == "shot":
        shot = Image.open(ROOT / "assets/screenshots/demo-desktop.png").convert("RGB")
        shot = shot.crop((110, 520, 1170, 1180)).resize((760, 474), Image.LANCZOS)
        img.paste(shot, (450, 230))
        d.rectangle([450, 230, 1210, 704], outline=LINE, width=3)
    if kind == "title":
        big = Image.open(ROOT / "assets/logo.png").convert("RGBA").resize((340, 340), Image.LANCZOS)
        img.paste(big, (850, 300), big)
    d.text((70, H - 52), "github.com/agungvg/perisai-ucan · simulated service — no real deal/funds",
           font=f(FM, 21), fill=MUT)
    return img

tmp = ROOT / "video" / "_frames"; tmp.mkdir(parents=True, exist_ok=True)
concat = []
for i, (dur, kind, title, body) in enumerate(SCENES):
    p = tmp / f"scene{i}.png"; slide(kind, title, body).save(p)
    concat += [f"file '{p}'", f"duration {dur}"]
concat.append(f"file '{tmp}/scene{len(SCENES)-1}.png'")
(tmp / "list.txt").write_text("\n".join(concat))
out = ROOT / "video/perisai-ucan-demo.mp4"
subprocess.run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(tmp / "list.txt"),
                "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "medium",
                "-movflags", "+faststart", str(out)], check=True, capture_output=True)
print("video", out, out.stat().st_size)
