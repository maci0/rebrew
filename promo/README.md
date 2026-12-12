# Rebrew Espresso promo

## Cartoon

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="espresso-poster.png">
  <img src="espresso.svg" alt="The Rebrew barista pulls a shot of espresso into a 0x cup." width="800">
</picture>

[Silent 10-second loop](espresso.svg) · [Still image](espresso-poster.png)

The SVG includes all artwork and uses system monospace lettering for the hopper and tagline. The cartoon has no speech or captions track; on-screen text appears in the still image and SVG.

## Blender

Play [rebrew.mp4](rebrew.mp4) for the finished 10-second spot at 1280 × 720, 24 fps.

Open espresso.blend in Blender 5.3.1 for the animated shots. Render frames 1–168 to frames/frame-######.png. The end card and soundtrack are separate so the text and timing can change without rendering the scene again.

Run these commands from this directory with Blender and FFmpeg on PATH. `encode.sh` requires every frame 1–168, encodes to a staged temp file tagged bt709/tv, validates it with ffprobe (1280×720, 24 fps, 240 frames, 10 s, 48 kHz mono AAC), and only then replaces rebrew.mp4 by rename; a refusal exits nonzero and leaves the shipped video untouched.

```sh
blender -b --disable-autoexec espresso.blend -o //frames/frame-###### -F PNG -x 1 -f 1..168
./encode.sh
```

The edit dissolves into end-card.png at 6.5 seconds and finishes at 10 seconds. espresso.wav contains the full mix.
