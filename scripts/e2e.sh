#!/bin/bash
# Drives the real program against a real exFAT disk image, then yanks the disk.
# macOS only. Uses a throwaway HOME and a test build whose prompts are scripted.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d /tmp/fobe2e.XXXX); export HOME=$T/home; mkdir -p "$HOME"
[ -n "${GOCACHE:-}" ] || { echo "set GOCACHE first, because HOME is replaced"; exit 1; }
D=$T/vol; DEV=; fails=0
trap '[ -n "$DEV" ] && hdiutil detach -force "$DEV" >/dev/null 2>&1; rm -rf "$T"' EXIT
ok() { if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: got [$1], want [$2]"; fails=$((fails+1)); fi; }
has() { case "$1" in *"$2"*) echo "ok   $3";; *) echo "FAIL $3: [$1]"; fails=$((fails+1));; esac; }
not() { case "$1" in *"$2"*) echo "FAIL $3"; fails=$((fails+1));; *) echo "ok   $3";; esac; }
say_() { printf '%s\n' "$@" > "$HOME/answers"; }

go build -tags fobtest -o "$T/fob" . || exit 1
hdiutil create -quiet -size 60m -fs ExFAT -volname FOBTEST "$T/d.dmg" && mkdir "$D"
DEV=$(hdiutil attach -nobrowse -mountpoint "$D" "$T/d.dmg" | awk 'NR==1{print $1}')

P1="orbit candle velvet mango"; P2="glacier thimble rocket pepper anchor"
TOK="fake-$(openssl rand -hex 16)" # random, so a match elsewhere is a real leak
say_ short "$P1" "$P1" "$P1" "$P2" "$P2"
"$T/fob" init "$D" >/dev/null; ok $? 0 "init (after a weak passcode and a reused one were refused)"
cat > "$T/limit" <<'X'
$p = fork; exec @ARGV unless $p; $SIG{ALRM} = sub { print STDERR "TIMED OUT\n"; kill 9, $p }; alarm 15; waitpid $p, 0; exit($? >> 8 || $? & 127);
X
F="perl $T/limit sh $D/fob" # a step that hangs is killed after 15s and fails
$F status >/dev/null; ok $? 4 "starts locked"
say_ ""; $F list >/dev/null 2>&1; ok $? 3 "cancelling the passcode window refuses the command"
say_ wrong "$P1"; $F unlock >/dev/null; ok $? 0 "unlock on the second try"
: > "$HOME/asked"
say_ "$TOK"; $F add github --account test >/dev/null; ok $? 0 "add"
say_ "root-password-1"; $F add google --breakglass >/dev/null; ok $? 0 "add break-glass"
out=$($F list; $F list --json); has "$out" "google-owner" "list"; not "$out" "$TOK" "list hides values"
out=$($F http github GET /user -i 2>&1); has "$out" "401" "real GitHub rejected the fake token"; not "$out" "$TOK" "no leak"
out=$($F http github POST /user/repos -d '{"name":"x"}' 2>&1); has "$out" "401" "writes go straight through"
$F run --with github -- true; ok $? 0 "programs run straight away"
ok "$(grep -c '^== approve' "$HOME/asked")" 0 "no questions after unlocking"
sleep 0.3; has "$(cat "$HOME/told")" "Fob used github | Reading from api.github.com" "using a key shows a notification"
printf "made-up-$(openssl rand -hex 8)" > "$HOME/clip"; $F save acme >/dev/null; ok $? 0 "a key can be saved without a website"; out=$($F list); has "$out" "anywhere" "and it can go anywhere"
$F confirm on >/dev/null
say_ deny; $F http github POST /user/repos -d '{"name":"x"}' >/dev/null 2>&1; ok $? 3 "denied write exits 3"
say_ once; out=$(echo piped | $F run --with github -- sh -c 'cat; echo $GH_TOKEN; exit 5'); ok $? 5 "run passes exit code"
has "$out" "piped" "run passes stdin"; has "$out" "[fob:github]" "run hides the key"
printf 'code-1\ncode-2\n' > "$HOME/clip"; say_ once; $F add email --breakglass --clipboard >/dev/null; ok $? 0 "add from the clipboard"
ok "$(cat "$HOME/clip")" "" "clipboard is cleared"
printf "sbp_$(openssl rand -hex 20)" > "$HOME/clip"; out=$($F save); has "$out" 'Supabase key as "supabase"' "save recognises a copied key"
out=$($F checkup); has "$out" "could not take it back" "checkup finds the GitHub gap"; has "$out" "no backup" "checkup wants a backup"
out=$($F incident); has "$out" "Email and sign-in" "incident plan"; not "$out" "root-password" "plan has no secrets"
K="ghp_$(openssl rand -hex 18)"; : > "$HOME/clip"
python3 -I scripts/pty.py sh "$D/fob" <<X; ok $? 0 "password manager: open, paste, save, copy, view, delete"
want Password
send nope\r
want match
never github
send $P1\r
want saved
paste $K
want looks like a key for GitHub
never $K
send \r\r\r\r
want Saved github-2
send \r
want Copied github-2
send v
want $K
send v
never $K
X
ok "$(cat "$HOME/clip")" "$K" "Enter put it on the clipboard"
out=$($F copy github-2 2>&1 </dev/null); ok $? 3 "without the password, copy is refused"; not "$out" "$K" "and shows nothing"

# Files.
mkdir -p "$T/shop"; SEC="s3cr-$(openssl rand -hex 12)"; printf 'API_SECRET=%s\nPORT=3000\n' "$SEC" > "$T/shop/.env"
head -c 5000 /dev/urandom > "$T/shop/cert.p12"; printf 'kind: Config\ntoken: %s\n' "$SEC" > "$T/shop/kubeconfig"
say_ once once once once once once
out=$(cd "$T/shop" && $F save .env); ok $? 0 "save a .env file"; has "$out" 'Saved "shop.env"' "named after its folder"; has "$out" "still at .env" "and says where the original is"
out=$($F save "$T/shop/cert.p12"); has "$out" "COMMAND {cert.p12}" "saving another file says how to use it"
$F save "$T/shop/kubeconfig" >/dev/null
out=$($F list); has "$out" "its variables" "list shows a .env file"; has "$out" "KUBECONFIG" "a kubeconfig is recognised"; not "$out" "$SEC" "list hides what is inside"
$F confirm off >/dev/null
has "$($F run --with shop.env -- sh -c 'echo $API_SECRET on $PORT')" "[fob:shop.env] on 3000" "a program gets the variables; output hides the secret"
$F run --with cert.p12 -- cmp {cert.p12} "$T/shop/cert.p12"; ok $? 0 "a program gets the exact file"
$F run --with kubeconfig -- sh -c 'cmp "$KUBECONFIG" "$1"' sh "$T/shop/kubeconfig"; ok $? 0 "or finds it through its variable"
ok "$(find "$HOME/.fob" -path '*-files/*')" "" "no copies left on this computer"
(cd "$T/shop" && $F save .env) >/dev/null 2>&1; ok $? 1 "saving the same name again is refused"
$F rotate shop.env --file "$T/shop/.env" >/dev/null; ok $? 0 "rotate takes a file"
out=$($F save ./nope.pem 2>&1); ok $? 2 "a missing file is an error"; has "$out" "no file at" "and says so"
python3 -I scripts/pty.py sh "$D/fob" <<X; ok $? 0 "password manager: drag a file in"
want Password
send $P1\\r
want saved
paste $T/shop/cert.p12
want New file
send \\r\\r
want Saved cert.p12-2
X
$F confirm on >/dev/null
out=$($F log); has "$out" "denied" "log records the denial"
not "$(ps axww -o command)" "$TOK" "key is not in the process list"
not "$(grep -raF "$TOK" "$HOME/.fob" "$D" 2>/dev/null)" "$TOK" "key is not on disk"
lsof +D "$D" 2>/dev/null | grep -q fob; ok $? 1 "nothing keeps the drive busy"

say_ once; $F run --with github -- sh -c 'echo $$ > '"$T"'/pid; sleep 50' >/dev/null 2>&1 & job=$!
for i in $(seq 40); do [ -s "$T/pid" ] && break; sleep .1; done; pid=$(cat "$T/pid")
kill -0 "$pid"; ok $? 0 "a job is running with the key"
hdiutil detach -force "$DEV" >/dev/null; DEV=; t0=$(perl -MTime::HiRes=time -e 'print time')
for i in $(seq 60); do kill -0 "$pid" 2>/dev/null || break; sleep .05; done
echo "     stopped $(perl -MTime::HiRes=time -e "printf '%.1f', time-$t0")s after the yank"
kill -0 "$pid" 2>/dev/null; ok $? 1 "yank kills the job"
wait $job; ok $? 4 "the waiting command exits 4"; sleep .5
pgrep -f "$HOME/.fob/run/fob-.* __daemon" >/dev/null; ok $? 1 "yank ends the background process"

DEV=$(hdiutil attach -nobrowse -mountpoint "$D" "$T/d.dmg" | awk 'NR==1{print $1}')
$F status >/dev/null; ok $? 4 "plugged back in, still locked"
printf "re_$(openssl rand -hex 20)" > "$HOME/clip"; say_ "$P1"; has "$($F save)" "Resend" "a locked Fob asks for the passcode, then carries on"
has "$($F list)" "github" "keys survived the yank"
$F install >/dev/null; has "$(FOB_ROOT=$D sh "$HOME/.local/bin/fob" status)" "Unlocked" "the installed command finds the drive"
$F lock >/dev/null; $F status >/dev/null; ok $? 4 "lock"

# The one-line installer, piped into sh on a real terminal.
arch=$(uname -m | sed s/x86_64/amd64/); mkdir -p "$T/dl/fob" "$T/USB2"
cp "$T/fob" "$T/dl/fob/fob-darwin-$arch"; echo other > "$T/dl/fob/fob-linux-amd64"; echo keep > "$T/USB2/photo.jpg"
tar -C "$T/dl" -czf "$T/dl/fob.tar.gz" fob; (cd "$T/dl" && shasum -a 256 fob.tar.gz > fob.tar.gz.sha256)
get="cat install.sh | FOB_DOWNLOAD=file://$T/dl sh"
: > "$HOME/drives"; (sleep 2; printf '%s\n' "$T/USB2" "$D" > "$HOME/drives") &
say_ "$P1" "$P1" "$P2" "$P2"
python3 -I scripts/pty.py sh -c "$get" <<X; ok $? 0 "one-liner: waits for a drive, finds it, sets it up"
want Plug in a USB drive
want › USB2
want 1 item on it, which stays
want already a Fob; update
send \\r
want is now a Fob
want use my fob
X
ok "$(cat "$T/USB2/photo.jpg")" keep "files already on the drive are untouched"
say_ "$P1"; out=$(FOB_ROOT=$T/USB2 "$T/fob" unlock); ok $? 0 "the new Fob opens"; ok "$(cat "$T/USB2/bin/fob-linux-amd64")" other "it carries programs for other computers"
FOB_ROOT=$T/USB2 "$T/fob" lock >/dev/null
say_ "$P1"; $F unlock >/dev/null; keys=$(cd "$D" && find keys secrets breakglass -type f | sort | xargs shasum | shasum)
python3 -I scripts/pty.py sh -c "$get" <<X; ok $? 0 "one-liner updates a Fob"
want › USB2
send \\x1b[B
want › vol
send \\r
want Your keys were not touched
want locked now
X
ok "$(cd "$D" && find keys secrets breakglass -type f | sort | xargs shasum | shasum)" "$keys" "and leaves every key alone"
ok "$(cat "$D/bin/fob-linux-amd64")" other "with new programs"
$F status >/dev/null; ok $? 4 "locked after an update"; say_ "$P1"; $F unlock >/dev/null; has "$($F list)" github "and opens again"; $F lock >/dev/null
echo x >> "$T/dl/fob.tar.gz"; out=$(sh -c "$get" 2>&1); ok $? 1 "a changed download is refused"; has "$out" "damaged" "and says so"
out=$(head -c 1500 install.sh | HOME=$T/none sh 2>&1); [ ! -e "$T/none" ]; ok $? 0 "a cut-off script does nothing"
ok "$(ls -d "$HOME"/.fob/download.* 2>/dev/null)" "" "no downloads left behind"
echo; [ $fails = 0 ] && echo "ALL PASSED" || { echo "$fails FAILED"; exit 1; }
