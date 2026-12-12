#!/bin/sh
# Run from promo/ after rendering frames/frame-000001.png through frame-000168.png.
set -eu
ffmpeg -hide_banner -loglevel error -y -framerate 24 -start_number 1 -i "${1:-frames}/frame-%06d.png" \
  -loop 1 -framerate 24 -i end-card.png -i espresso.wav \
  -filter_complex '[0:v]format=yuv444p,fade=in:0:5[scene];[1:v]format=yuv444p[card];[scene][card]xfade=transition=fade:duration=0.5:offset=6.5,format=yuv420p[v]' \
  -map '[v]' -map 2:a -t 10 -c:v libx264 -crf 16 -preset medium -c:a aac -b:a 160k -movflags +faststart rebrew.mp4
