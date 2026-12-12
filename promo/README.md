# Rebrew Espresso promo

## Cartoon

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="espresso-poster.png">
  <object data="espresso.svg" type="image/svg+xml" role="img" aria-label="The Rebrew barista pulls a shot of espresso into a 0x cup." width="800" height="450">Animated espresso cartoon. A still image is linked below.</object>
</picture>

[Silent 10-second loop](espresso.svg) · [Still image](espresso-poster.png)

Opening the loop directly animates without controls; the still image is the
reduced-motion and screen-reader-safe alternative. In a browser page, embed
the SVG with `<object>` and a pause button so `prefers-reduced-motion` and
pause can stop the SMIL animation (WCAG 2.2.2, 2.3.3).

The SVG includes all artwork and uses system monospace lettering for the hopper and tagline. The cartoon has no speech or captions track; on-screen text appears in the still image and SVG.

## Blender

Play [rebrew.mp4](rebrew.mp4) for the finished 10-second spot at 1280 × 720, 24 fps. The silent cartoon's companion [espresso-cartoon.mp4](espresso-cartoon.mp4) is the same 10-second timing with sound; it carries the same bt709/tv colour tags (retag through a staged, ffprobe-validated rename; `-c copy -color_*` alone only rewrites the container tags, not the H.264 VUI players read, so add `-bsf:v h264_metadata=colour_primaries=1:transfer_characteristics=1:matrix_coefficients=1`, never in place).

Open espresso.blend in Blender 5.3.1 for the animated shots. Render frames 1–168 to frames/frame-######.png. The end card and soundtrack are separate so the text and timing can change without rendering the scene again.

Run these commands from this directory with Blender and FFmpeg on PATH. `encode.sh` requires every frame 1–168, encodes to a staged temp file tagged bt709/tv, validates it with ffprobe (1280×720, 24 fps, 240 frames, 10 s, 48 kHz mono AAC), and only then replaces rebrew.mp4 by rename; a refusal exits nonzero and leaves the shipped video untouched.

```sh
blender -b --disable-autoexec espresso.blend -o //frames/frame-###### -F PNG -x 1 -f 1..168
./encode.sh
```

The edit dissolves into end-card.png at 6.5 seconds and finishes at 10 seconds. espresso.wav contains the full mix.
