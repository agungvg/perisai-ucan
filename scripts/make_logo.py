"""Premium glossy shield logo for Perisai UCAN (PIL only, deterministic).
Perisai = shield in Indonesian. Deep teal enamel, brass rim, chain-link delegation mark."""
import math, pathlib
from PIL import Image, ImageDraw, ImageFilter, ImageFont

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
cx = cy = S // 2

# coin body: radial deep-teal enamel
d = ImageDraw.Draw(img, "RGBA")
for r in range(470, 0, -2):
    t = r / 470
    col = (int(8 + 26 * (1 - t) ** 1.5), int(52 + 92 * (1 - t) ** 1.3), int(58 + 84 * (1 - t)), 255)
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=col)
d.ellipse([cx-470, cy-470, cx+470, cy+470], outline=(232, 197, 120, 255), width=14)
d.ellipse([cx-408, cy-408, cx+408, cy+408], outline=(250, 230, 180, 190), width=5)
for i in range(72):  # reeded edge
    a = 2 * math.pi * i / 72
    d.line([cx + 438*math.cos(a), cy + 438*math.sin(a), cx + 462*math.cos(a), cy + 462*math.sin(a)],
           fill=(240, 214, 150, 170), width=5)

# shield silhouette (bezier-ish polygon), brass fill with teal inset
def shield_points(scale, cy_off=0):
    pts = []
    top, bot = cy - 300*scale + cy_off, cy + 330*scale + cy_off
    w = 250*scale
    pts += [(cx - w, top), (cx + w, top), (cx + w, cy + 40*scale + cy_off)]
    for i in range(1, 21):  # right curve to bottom point
        t = i / 20
        x = cx + w * (1 - t*t)
        y = (cy + 40*scale + cy_off) + (bot - cy - 40*scale) * t
        pts.append((x, y))
    for i in range(19, -1, -1):
        t = i / 20
        x = cx - w * (1 - t*t)
        y = (cy + 40*scale + cy_off) + (bot - cy - 40*scale) * t
        pts.append((x, y))
    pts.append((cx - w, top))
    return pts

d.polygon(shield_points(1.0, -40), fill=(222, 184, 102, 255), outline=(255, 244, 205, 255), width=6)
d.polygon(shield_points(0.86, -40), fill=(10, 74, 78, 255))

# delegation chain: three linked nodes down the shield (owner -> agent -> worker), narrowing
nodes = [(cx, cy - 235, 58), (cx, cy - 95, 46), (cx, cy + 28, 34)]
for (x1, y1, _), (x2, y2, _) in zip(nodes, nodes[1:]):
    d.line([x1, y1, x2, y2], fill=(250, 236, 190, 255), width=16)
for x, y, r in nodes:
    d.ellipse([x-r, y-r, x+r, y+r], fill=(240, 205, 120, 255), outline=(255, 250, 230, 255), width=7)
    d.ellipse([x-r//3, y-r//3, x+r//3, y+r//3], fill=(8, 60, 64, 255))
# keyhole spark at bottom point
d.ellipse([cx-16, cy+118, cx+16, cy+150], fill=(250, 236, 190, 255))
d.polygon([(cx-10, cy+140), (cx+10, cy+140), (cx+16, cy+196), (cx-16, cy+196)], fill=(250, 236, 190, 255))

# gloss
gloss = Image.new("RGBA", (S, S), (0, 0, 0, 0))
ImageDraw.Draw(gloss).ellipse([cx-430, cy-520, cx+200, cy-40], fill=(255, 255, 255, 80))
gloss = gloss.filter(ImageFilter.GaussianBlur(70))
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).ellipse([cx-470, cy-470, cx+470, cy+470], fill=255)
img.paste(Image.alpha_composite(img, gloss), (0, 0), mask)

d = ImageDraw.Draw(img, "RGBA")
try:
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 104)
    small = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 36)
except Exception:
    font = small = ImageFont.load_default()
d.text((cx, cy + 288), "PERISAI", font=font, anchor="mm", fill=(255, 246, 214, 255),
       stroke_width=3, stroke_fill=(6, 44, 48, 255))
d.text((cx, cy + 358), "UCAN · AGENT PERMISSIONS", font=small, anchor="mm", fill=(196, 236, 230, 240))

out = pathlib.Path(__file__).resolve().parents[1] / "assets"
out.mkdir(exist_ok=True)
img.save(out / "logo.png")
img.resize((256, 256), Image.LANCZOS).save(out / "logo-256.png")
print("logo", (out / "logo.png").stat().st_size)
