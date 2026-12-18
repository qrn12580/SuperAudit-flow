#!/usr/bin/env bash
# gen_evidence.sh - generic command-evidence generator.
# Runs arbitrary shell commands, renders each command + its real output as a
# terminal-style HTML page (same style as S1-S4-curl-evidence.png), and
# screenshots it with headless Chrome. Each command shows a real prompt
# (user@host:cwd$) and can run in its own working directory.
#
# Usage:
#   gen_evidence.sh -o out.png [-t "title"] [-w width] [-s "section"]
#                   [-d dir] [-f file] [-c "cmd"] ...
#
#   -o FILE      output PNG (default: evidence.png)
#   -t TITLE     page title (default: "Command Evidence")
#   -w WIDTH     render width in px (default: 1280)
#   -s HEADING   start a new section with a blue heading (repeatable)
#   -d DIR       working directory for ALL following -c/-f commands
#                (repeatable; prompt shows the effective dir of each command)
#   -f FILE      read commands from FILE, one per line ('#' comment; trailing '\'
#                or an unclosed double-quote continues the command).
#                Special lines inside FILE:  @cd /some/dir   -> switch dir
#   -c "CMD"     add a single command (-c/-f/-s/-d can be mixed, in order)
#
# Notes:
#   * Commands run through `bash` in the effective directory, stdout+stderr
#     captured, 120s timeout each; non-zero exit appended as "[exit code: N]".
#   * A footer with UTC timestamp, host, user and script cwd is added.
#   * Page height is computed from output size (wrap-aware), long outputs OK.
#   * Deps: google-chrome/chromium (or CHROME=... env), python3.
set -u

OUT="evidence.png"; TITLE="Command Evidence"; WIDTH=1280; CUR_DIR="$PWD"
ITEMS=()   # ordered: "s:<heading>" | "c:<TAB><dir><TAB><command>"
_add(){ ITEMS+=("$1"); }
while [ $# -gt 0 ]; do case "$1" in
  -o) OUT="$2"; shift 2;;
  -t) TITLE="$2"; shift 2;;
  -w) WIDTH="$2"; shift 2;;
  -s) _add "s:$2"; shift 2;;
  -d) [ -d "$2" ] || { echo "no such dir: $2"; exit 1; }; CUR_DIR="$(cd "$2" && pwd)"; shift 2;;
  -f) [ -r "$2" ] || { echo "cannot read: $2"; exit 1; }
      line=""
      while IFS= read -r raw; do
        raw="${raw%$'\r'}"
        if [ -n "$line" ]; then line="$line
$raw"
        else
          case "$raw" in ''|'#'*) continue;; esac
          case "$raw" in '@cd '*)
            d="${raw#@cd }"; [ -d "$d" ] || { echo "no such dir: $d"; exit 1; }
            CUR_DIR="$(cd "$d" && pwd)"; continue;;
          esac
          line="$raw"
        fi
        case "$line" in *\\) line="${line%\\}"; continue;; esac
        [ $(( $(printf '%s' "$line" | tr -cd '"' | wc -c) % 2 )) -eq 1 ] && continue
        _add "c:$(printf '\t')${CUR_DIR}$(printf '\t')${line}"; line=""
      done < "$2"
      [ -n "$line" ] && _add "c:$(printf '\t')${CUR_DIR}$(printf '\t')${line}"; shift 2;;
  -c) _add "c:$(printf '\t')${CUR_DIR}$(printf '\t')$2"; shift 2;;
  *)  echo "unknown arg: $1"; exit 1;;
esac; done
[ ${#ITEMS[@]} -eq 0 ] && { sed -n '2,23p' "$0"; exit 1; }

CHROME="${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser)}"
[ -z "$CHROME" ] && { echo "chrome not found (set CHROME=/path/to/chrome)"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pretty_dir(){ d="${1/#$HOME/\~}"; printf '%s' "${d:-/}"; }

# ---- run commands, capture real output ---------------------------------------------
: > "$TMP/body.html"
for item in "${ITEMS[@]}"; do
  kind="${item%%:*}"; rest="${item#*:}"
  if [ "$kind" = "s" ]; then
    python3 - "$TMP/body.html" "$rest" <<'PYEOF'
import html, sys
with open(sys.argv[1], "a") as f:
    f.write('<h3>' + html.escape(sys.argv[2]) + '</h3>\n')
PYEOF
    continue
  fi
  dir="$(printf '%s' "$rest"   | cut -f2)"
  cmd="$(printf '%s' "$rest"   | cut -f3-)"
  PROMPT="$(id -un)@$(hostname):$(pretty_dir "$dir")$"
  printf '%s' "$cmd" > "$TMP/cmd"
  ( cd "$dir" && timeout 120 bash "$TMP/cmd" ) > "$TMP/out" 2>&1; RC=$?
  OUT_TEXT="$(cat "$TMP/out")"
  [ "$RC" -ne 0 ] && OUT_TEXT="${OUT_TEXT}
[exit code: $RC]"
  python3 - "$TMP/body.html" "$PROMPT" "$cmd" "$OUT_TEXT" "$WIDTH" <<'PYEOF'
import html, math, sys
body, prompt, cmd, out, width = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
with open(body, "a") as f:
    f.write('<div class="cmd">' + html.escape(prompt) + ' ' + html.escape(cmd) + '</div>\n')
    f.write('<pre class="out">' + html.escape(out) + '</pre>\n')
# visual lines: account for word-wrap (~9px per char at 15px monospace)
chars = max(20, (width - 40) // 9)
vlines = lambda s: sum(max(1, math.ceil(len(l) / chars)) for l in s.split('\n'))
with open(body + ".vlines", "a") as f:
    f.write(str(vlines(prompt + ' ' + cmd) + vlines(out)) + "\n")
PYEOF
done
TOTAL_LINES=$(awk '{s+=$1} END{print s+0}' "$TMP/body.html.vlines" 2>/dev/null || echo 0)

# ---- provenance footer ---------------------------------------------------------------
STAMP="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
FOOTER="captured: $STAMP | host: $(hostname) | user: $(id -un) | cwd: $PWD"

# ---- terminal-style HTML (matches S1-S4-curl-evidence.png) ----------------------------
esc(){ printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }
{
  printf '<!DOCTYPE html><html><head><meta charset="utf-8"><title>%s</title>\n' "$(esc "$TITLE")"
  cat <<'CSS'
<style>
 body{background:#300a24;margin:0;padding:16px;}
 h3{color:#729fcf;font-family:monospace;margin:14px 0 6px;}
 .cmd{color:#8ae234;font-family:'Ubuntu Mono','DejaVu Sans Mono',monospace;
      font-size:15px;white-space:pre-wrap;word-break:break-all;}
 .out{color:#ffffff;font-family:'Ubuntu Mono','DejaVu Sans Mono',monospace;
      font-size:15px;line-height:1.45;margin:0 0 4px;
      white-space:pre-wrap;word-break:break-all;}
 .foot{color:#888888;font-family:monospace;font-size:11px;margin-top:16px;}
</style>
CSS
  printf '</head><body><h3>%s</h3>\n' "$(esc "$TITLE")"
  cat "$TMP/body.html"
  printf "<div class='foot'>%s</div></body></html>\n" "$(esc "$FOOTER")"
} > "$TMP/page.html"

# ---- height from content size, render & screenshot -------------------------------------
HEIGHT=$(( TOTAL_LINES * 24 + 220 ))
[ "$HEIGHT" -gt 30000 ] && HEIGHT=30000
"$CHROME" --headless=new --no-sandbox --disable-gpu \
  --user-data-dir="$TMP/profile" --window-size="${WIDTH},${HEIGHT}" \
  --screenshot="$OUT" "file://$TMP/page.html" >/dev/null 2>&1
[ -s "$OUT" ] && echo "[ok] $OUT ($(du -h "$OUT" | cut -f1), ${WIDTH}x${HEIGHT})" || { echo "FAIL: no screenshot"; exit 1; }
