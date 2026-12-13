#!/bin/sh
# Encode rebrew.mp4 from rendered frames, staged and validated before publish.
#
# Run from promo/ after rendering frames/frame-000001.png through
# frame-000168.png (see README.md). The frames encode to a temporary file in
# this directory; the staged file is decoded and probed, and only a pass
# replaces rebrew.mp4 (one rename). Any refusal leaves the previous video
# untouched and exits nonzero naming the failing check.
set -eu

cd "$(dirname "$0")"

frames_dir=${1:-frames}
first_frame=1
last_frame=168
expected_video_frames=240
dest=rebrew.mp4

die() {
  printf 'encode.sh: %s\n' "$1" >&2
  exit 1
}

command -v ffmpeg >/dev/null 2>&1 || die "ffmpeg not found on PATH"
command -v ffprobe >/dev/null 2>&1 || die "ffprobe not found on PATH"

# The edit is timed for exactly frames 1..168 at 24 fps (7 s of scene, an
# xfade into the end card at 6.5 s, trimmed to 10 s). A shorter sequence used
# to encode "successfully" and overwrite the shipped video with a wrong one.
n=0
while [ "${n}" -lt "${last_frame}" ]; do
  n=$((n + 1))
  frame=$(printf '%s/frame-%06d.png' "${frames_dir}" "${n}")
  [ -f "${frame}" ] || die "missing ${frame} (expected every frame ${first_frame}..${last_frame} in ${frames_dir})"
done
[ -f end-card.png ] || die "missing end-card.png"
[ -f espresso.wav ] || die "missing espresso.wav"

# Pre-validate the inputs with the same decoder the encode uses, naming the
# offending file. Existence alone let a wrong-size or corrupt frame ride to
# a generic ffmpeg failure (or a silent scaler/resampler fixing geometry and
# sample rate behind the contract's back): every frame and the end card must
# be 1280x720, and the soundtrack must already be the 48 kHz mono PCM the
# gate pins, so a retimed or remixed source refuses here instead of being
# silently resampled into the shipped movie.
# Sets _size to "$1"'s "WxH" in a global (die() inside a $(...) would exit
# only the subshell and lose the message). Refuses naming the file when it
# does not probe as an image.
probe_w_h() {  # $1 = path
  _probe=$(ffprobe -v error -select_streams v:0 \
    -show_entries stream=width,height -of default=nw=1:nk=0 "$1" 2>/dev/null) \
    || die "$1 does not probe as an image (corrupt or not a PNG)"
  # A scan whose last key is not the wanted one ends false: use if-forms so
  # set -e cannot kill the $(...) before the refusal can name the file.
  _w=$(printf '%s\n' "${_probe}" | while IFS='=' read -r _k _v; do
    if [ "${_k}" = "width" ]; then printf '%s\n' "${_v}"; fi
  done)
  _h=$(printf '%s\n' "${_probe}" | while IFS='=' read -r _k _v; do
    if [ "${_k}" = "height" ]; then printf '%s\n' "${_v}"; fi
  done)
  if [ -z "${_w}" ] || [ -z "${_h}" ]; then
    die "$1 does not probe as an image (corrupt or not a PNG)"
  fi
  _size="${_w}x${_h}"
}
n=0
while [ "${n}" -lt "${last_frame}" ]; do
  n=$((n + 1))
  frame=$(printf '%s/frame-%06d.png' "${frames_dir}" "${n}")
  probe_w_h "${frame}"
  [ "${_size}" = "1280x720" ] || die "${frame} is ${_size}, not 1280x720; re-render at the shipped size"
done
probe_w_h end-card.png
[ "${_size}" = "1280x720" ] || die "end-card.png is ${_size}, not 1280x720"
wav_probe=$(ffprobe -v error -select_streams a:0 \
  -show_entries stream=codec_name,sample_rate,channels \
  -of default=nw=1:nk=0 espresso.wav 2>/dev/null) \
  || die "espresso.wav does not probe as an audio stream"
_wav_rate=$(printf '%s\n' "${wav_probe}" | while IFS='=' read -r _k _v; do
  if [ "${_k}" = "sample_rate" ]; then printf '%s\n' "${_v}"; fi
done)
_wav_channels=$(printf '%s\n' "${wav_probe}" | while IFS='=' read -r _k _v; do
  if [ "${_k}" = "channels" ]; then printf '%s\n' "${_v}"; fi
done)
_wav_codec=$(printf '%s\n' "${wav_probe}" | while IFS='=' read -r _k _v; do
  if [ "${_k}" = "codec_name" ]; then printf '%s\n' "${_v}"; fi
done)
if [ "${_wav_rate}" != "48000" ] || [ "${_wav_channels}" != "1" ] || [ "${_wav_codec}" != "pcm_s16le" ]; then
  die "espresso.wav is ${_wav_codec} ${_wav_rate} Hz x ${_wav_channels}ch, not pcm_s16le 48000 Hz mono; fix the mix, do not let the encoder resample/resize it"
fi

staged=$(mktemp .rebrew.mp4.tmp.XXXXXX)
# EXIT removes the staged file after a die(); INT/TERM must exit (not just
# remove it and resume a half-finished encode), so the trap names exit 130/143.
trap 'rm -f "${staged}"' EXIT
trap 'rm -f "${staged}"; exit 130' INT
trap 'rm -f "${staged}"; exit 143' TERM

# Reproducibility: ffmpeg's mp4 muxer embeds a wall-clock creation_time
# in the mvhd/tkhd atoms (and, on some builds, a @timezone tag) unless
# SOURCE_DATE_EPOCH pins it, so two encodes of the same frames differ
# byte-for-byte. Default it to 0 and honour an explicit
# SOURCE_DATE_EPOCH in the environment; never derive it from file
# mtimes, which record checkout/copy time (git sets them to checkout
# time), not source content. Pin locale/timezone for the same reason:
# an ambient TZ/locale must not leak into the container bytes.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
export SOURCE_DATE_EPOCH
TZ=UTC
export TZ
LC_ALL=C
export LC_ALL

# Encoder version float: libx264/ffmpeg builds differ legitimately
# (see the validate step below: the contract is probed fields, not
# bytes), so warn on stdout when the muxer differs from the shipped
# Lavf60.16.100 (ffmpeg 6.1) instead of silently re-encoding with a
# different toolchain. A hard pin would refuse every newer distro
# ffmpeg; the warning keeps the drift visible in build logs.
ffmpeg_version=$(ffmpeg -hide_banner -version 2>/dev/null | head -n 1 || true)
case "${ffmpeg_version}" in
  *"ffmpeg version 6.1"*) ;;
  *)
    printf 'WARNING: ffmpeg "%s" differs from the pinned promo toolchain (ffmpeg version 6.1 / Lavf60.16.100); output bytes will differ from the shipped video\n' "${ffmpeg_version}" >&2
    ;;
esac

# Colour is declared, not guessed: the Blender renders are sRGB frames, so the
# encode names bt709 primaries/transfer/matrix and tv range on the frames
# themselves (setparams) instead of leaving each ffmpeg build to choose or
# drop the tags (an untagged encode decodes with player-dependent defaults
# and shifts colour). setparams alone does not reach the H.264 VUI on every
# ffmpeg/libx264 build (the shipped mp4 probed transfer=iec61966-2-1,
# matrix=unknown), and a container tag does not rewrite the VUI either, so
# the h264_metadata bitstream filter pins the SPS VUI primaries/transfer/
# matrix to bt709 (1/1/1) in the same pass.
ffmpeg -hide_banner -loglevel error -y -framerate 24 -start_number 1 -i "${frames_dir}/frame-%06d.png" \
  -loop 1 -framerate 24 -i end-card.png -i espresso.wav \
  -filter_complex '[0:v]format=yuv444p,fade=in:0:5[scene];[1:v]format=yuv444p[card];[scene][card]xfade=transition=fade:duration=0.5:offset=6.5,format=yuv420p,setparams=color_primaries=bt709:color_trc=bt709:colorspace=bt709:range=tv[v]' \
  -map '[v]' -map 2:a -t 10 -c:v libx264 -crf 16 -preset medium -c:a aac -b:a 160k \
  -metadata creation_time= -bsf:v h264_metadata=colour_primaries=1:transfer_characteristics=1:matrix_coefficients=1 \
  -color_primaries bt709 -color_trc bt709 -colorspace bt709 -color_range tv \
  -movflags +faststart -f mp4 "${staged}" \
  || die "ffmpeg encode failed; ${dest} unchanged"

# Validate the staged file with the same decoders a player uses: a full decode
# (catches corrupt frames ffprobe headers hide) plus the stream contract the
# README promises (1280x720, 24 fps, 240 frames, bt709 tags, 48 kHz mono AAC,
# 10 s). Compare fields, not bytes: encoder builds differ legitimately.
# Count read frames, not the container header: nb_frames is what the
# muxer wrote, so a truncated staged file still probes 240/nb_frames while
# holding fewer. -count_frames decodes the stream to count, so a short
# stream the header claims whole refuses here; the decode below catches
# corruption the probe alone would ride past.
read_frames=$(ffprobe -v error -count_frames -select_streams v:0 \
  -show_entries stream=nb_read_frames \
  -of default=nw=1:nk=0 "${staged}") \
  || die "staged encode does not probe read frames; ${dest} unchanged"
[ "${read_frames}" = "${expected_video_frames}" ] \
  || die "staged encode read ${read_frames:-none} frames, not ${expected_video_frames} read frames; ${dest} unchanged"
ffmpeg -hide_banner -loglevel error -i "${staged}" -f null - \
  || die "staged encode does not decode cleanly; ${dest} unchanged"

probe_field() {  # always exits 0: empty output on a missing field is the refusal signal,
  # and the caller compares the assembled string against the expected contract
  # ffprobe prints one "key=value" per line (default format); read one field
  # by name so field order and unset fields (omitted in csv mode)
  # cannot make the check pass or fail spuriously.
  printf '%s\n' "$2" | while IFS='=' read -r key value; do
    if [ "${key}" = "$1" ]; then
      printf '%s\n' "${value}"
      return 0
    fi
  done
  return 0
}

# ffprobe names these color_transfer/color_space; the older color_trc/
# colorspace spellings are silently omitted from the output, which made
# the transfer/matrix check below vacuous (empty always passed).
video_probe=$(ffprobe -v error -select_streams v:0 \
  -show_entries stream=codec_name,width,height,avg_frame_rate,nb_frames,color_primaries,color_transfer,color_space,color_range \
  -of default=noprint_wrappers=1:nokey=0 "${staged}")
v_codec_name=$(probe_field codec_name "${video_probe}")
v_width=$(probe_field width "${video_probe}")
v_height=$(probe_field height "${video_probe}")
v_rate=$(probe_field avg_frame_rate "${video_probe}")
v_frames=$(probe_field nb_frames "${video_probe}")
v_primaries=$(probe_field color_primaries "${video_probe}")
v_trc=$(probe_field color_transfer "${video_probe}")
v_colorspace=$(probe_field color_space "${video_probe}")
v_range=$(probe_field color_range "${video_probe}")
video="${v_codec_name},${v_width},${v_height},${v_rate},${v_frames},${v_primaries}"
expected_video="h264,1280,720,24/1,${expected_video_frames},bt709"
# Transfer and matrix must read back bt709 in the stream itself: "unset"
# used to pass here, and the shipped file's VUI in fact said
# transfer=iec61966-2-1 (sRGB), matrix=unknown while primaries read bt709.
[ "${v_range}" = "tv" ] || die "staged colour range '${v_range}' is not tv; ${dest} unchanged"
case "${v_trc},${v_colorspace}" in
  "bt709,bt709") ;;
  *) die "staged colour transfer/matrix '${v_trc}/${v_colorspace}' is not bt709/bt709; ${dest} unchanged" ;;
esac
[ "${video}" = "${expected_video}" ] \
  || die "staged video stream '${video}' != expected '${expected_video}'; ${dest} unchanged"

audio_probe=$(ffprobe -v error -select_streams a:0 \
  -show_entries stream=codec_name,sample_rate,channels \
  -of default=noprint_wrappers=1:nokey=0 "${staged}")
a_codec_name=$(probe_field codec_name "${audio_probe}")
a_sample_rate=$(probe_field sample_rate "${audio_probe}")
a_channels=$(probe_field channels "${audio_probe}")
audio="${a_codec_name},${a_sample_rate},${a_channels}"
[ "${audio}" = "aac,48000,1" ] \
  || die "staged audio stream '${audio}' != expected 'aac,48000,1'; ${dest} unchanged"

duration_probe=$(ffprobe -v error -show_entries format=duration \
  -of default=noprint_wrappers=1:nokey=0 "${staged}")
duration=$(probe_field duration "${duration_probe}")
awk -v d="${duration}" 'BEGIN { exit !(d >= 9.99 && d <= 10.01) }' \
  || die "staged duration '${duration}s' is not 10s; ${dest} unchanged"

mv "${staged}" "${dest}"
trap - EXIT INT TERM  # clears the staged-file traps above
printf 'encode.sh: wrote %s (validated staged encode)\n' "${dest}"
