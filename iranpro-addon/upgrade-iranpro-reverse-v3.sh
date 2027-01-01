#!/usr/bin/env bash
# Existing supported Hiddify deployment only. Does not change the panel DB,
# users, subscriptions, pairing keys, chosen exit, or legacy Reverse service.
set -Eeuo pipefail
umask 077
PRESERVE_LOCAL_UI=0
case "${1:-}" in
    '') ;;
    --preserve-known-local-ui) PRESERVE_LOCAL_UI=1; shift ;;
    *) echo 'Usage: upgrade-iranpro-reverse.sh [--preserve-known-local-ui]' >&2; exit 2 ;;
esac
[[ $# == 0 ]] || exit 2
REPO=mehddi9964/Hiddify-Manager
RUN=53125731266
REF=e7cd348d8818a0409f2c985dbb071e3953ae6237
OLD=7688eaaef046a31f9384661482eac4c47342a0ab
PREV=f539cb9105929af061b399692673a5db71709e58
PIN=1b5e7263d8dfc36f2177adb2b3b8dc579858483b
ROOT=/opt/hiddify-manager
PANEL="$ROOT/services/panel/src"
LIVE="$PANEL/hiddifypanel/static/admin-v2"
LIB=/usr/local/libexec/iranpro-tunnel-v2
STATE=/etc/iranpro-tunnel-v2
ADAPTER=/usr/local/libexec/iranpro-reverse/control.py
TIMER=iranpro-tunnel-v2-reconcile.timer
RECONCILE=iranpro-tunnel-v2-reconcile.service
[[ $EUID -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
case "$(uname -m)" in
 aarch64|arm64) ARCH=arm64 ;;
 x86_64) ARCH=amd64 ;;
 *) echo 'Unsupported CPU'; exit 1 ;;
esac
for cmd in gh git jq python3 curl flock sha256sum systemctl; do command -v "$cmd" >/dev/null; done
[[ "$(git -C "$PANEL" rev-parse HEAD)" == "$PIN" ]] || { echo 'Unsupported panel source revision; no changes made.' >&2; exit 1; }
systemctl is-active --quiet hiddify-panel
test -f "$LIB/manager.py"
test -f "$ADAPTER"
test -d "$STATE/profiles"
test -s "$LIVE/.vite/manifest.json"

# Serialize this updater itself, without taking existing state locks during downloads.
exec 8>/root/.iranpro-hiddify-upgrade.lock
flock -n 8 || { echo 'Another upgrade is running'; exit 1; }
BACK=$(mktemp -d /root/hiddify-reverse-stable-XXXXXX)
WORK="$BACK/work"
mkdir -p "$WORK"/{candidate,old,prev,new,ui} "$BACK/files"
echo "Backup: $BACK"

echo '=== VERIFY MATCHING CI RUN ==='
test "$(gh run view "$RUN" --repo "$REPO" --json headSha,conclusion --jq '.headSha+" "+.conclusion')" = "$REF success"
gh run download "$RUN" --repo "$REPO" --name "hiddify-reverse-auto-core-$ARCH" --dir "$WORK/candidate"
test "$(cat "$WORK/candidate/COMMIT")" = "$REF"
(cd "$WORK"; sha256sum --strict -c candidate/SHA256SUMS)
chmod 755 "$WORK/candidate/xray"
"$WORK/candidate/xray" version | grep -F 'Xray 26.12.22'

gh run download "$RUN" --repo "$REPO" --name hiddify-admin-reverse-auto --dir "$WORK/ui"
verify_ui() {
    test -s "$1/.vite/manifest.json"
    test -s "$1/index.html"
    python3 - "$1" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
m=json.loads((p/'.vite/manifest.json').read_text())
assert m
for entry in m.values():
    for path in [entry.get('file'),*entry.get('css',[]),*entry.get('assets',[])]:
        if path:
            q=pathlib.PurePosixPath(path)
            assert not q.is_absolute() and '..' not in q.parts
            assert (p/q).is_file()
assert any(e.get('isEntry') and e.get('file') for e in m.values())
print('UI MANIFEST AND ASSETS OK')
PY
}
UI="$WORK/ui"
verify_ui "$UI"

echo '=== COMPARE PANEL OVERLAYS ==='
for KIND in old prev new; do
    case "$KIND" in old) SHA=$OLD;; prev) SHA=$PREV;; new) SHA=$REF;; esac
    gh api "repos/$REPO/contents/iranpro-addon/admin-reverse-psiphon.patch?ref=$SHA" --jq '.content' | base64 -d > "$WORK/$KIND.patch"
    git -C "$PANEL" archive "$PIN" | tar -xf - -C "$WORK/$KIND"
    git -C "$WORK/$KIND" apply --check "$WORK/$KIND.patch"
    git -C "$WORK/$KIND" apply "$WORK/$KIND.patch"
done

# Only overwrite exact changed overlay files. Preserve only explicitly supported local views.
python3 - "$PANEL" "$WORK" "$BACK/source-paths" "$PRESERVE_LOCAL_UI" <<'PY'
import hashlib,json,pathlib,shutil,subprocess,sys
panel,work,out=map(pathlib.Path,sys.argv[1:4])
preserve=sys.argv[4]=='1'
def paths(kind):
    return {s.removeprefix('+++ b/') for s in (work/(kind+'.patch')).read_text().splitlines() if s.startswith('+++ b/')}
known=paths('old')|paths('prev')|paths('new')
for p in known:
    q=pathlib.PurePosixPath(p)
    assert q.parts[0]=='hiddifypanel' and '..' not in q.parts and not q.is_absolute()
    a,b,c,prev=work/'old'/p,work/'new'/p,panel/p,work/'prev'/p
    if not (a.is_file() and b.is_file() and c.is_file() and prev.is_file()):
        raise SystemExit('Overlay paths differ; review before updating: '+p)
    if c.read_bytes() not in (a.read_bytes(),b.read_bytes(),prev.read_bytes()):
        raise SystemExit('Local overlay modification detected; review before updating: '+p)
scope='hiddifypanel/admin_v2'
tracked=subprocess.check_output(['git','-C',str(panel),'diff','--name-only','HEAD','--',scope],text=True).splitlines()
untracked=subprocess.check_output(['git','-C',str(panel),'ls-files','--others','--exclude-standard','--',scope],text=True).splitlines()
unknown=set(tracked+untracked)-known
allowed={
    'hiddifypanel/admin_v2/src/features/iranpro/views/IndependentXrayView.vue',
    'hiddifypanel/admin_v2/src/features/iranpro/views/IranProView.vue',
    'hiddifypanel/admin_v2/src/features/iranpro/views/NativeBondView.vue',
}
if unknown and (not preserve or not unknown <= allowed):
    raise SystemExit('Local Admin V2 customization detected; cannot replace built UI safely: '+', '.join(sorted(unknown)))
# Keep byte-identical copies of the known non-overlapping local custom views.
# Other customizations and changes to overlay files still abort.
snap={}
for p in sorted(unknown):
    src=panel/p
    dst=work/'new'/p
    if not src.is_file() or src.is_symlink() or src.resolve()!=src:
        raise SystemExit('Unsafe or deleted local UI file: '+p)
    if dst.is_symlink() or dst.resolve()!=dst:
        raise SystemExit('Unsafe candidate UI path: '+p)
    dst.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(src,dst)
    snap[p]=hashlib.sha256(dst.read_bytes()).hexdigest()
    print('Preserved local Admin V2 view:',p)
(work/'preserved-ui.json').write_text(json.dumps(snap))
changed=sorted(p for p in known if (panel/p).read_bytes()!=(work/'new'/p).read_bytes())
out.write_text(''.join(p+'\n' for p in changed))
print('Overlay paths to update:',', '.join(changed) or '(UI bundle only)')
PY

if [[ "$(jq 'length' "$WORK/preserved-ui.json")" != 0 ]]; then
    echo '=== BUILD ADMIN UI WITH PRESERVED LOCAL VIEWS (staging only) ==='
    # The CI UI does not contain these local changes. Compile the merged tree,
    # never the running source directory, with Hiddify's existing build helper.
    UI="$WORK/new/hiddifypanel/static/admin-v2"
    rm -rf -- "$UI"
    (
        set +e
        set +u
        cd "$ROOT" || exit 1
        source scripts/common/utils.sh
        declare -F build_panel_admin_ui >/dev/null || exit 1
        build_panel_admin_ui "$WORK/new" --force
        exit $?
    )
    verify_ui "$UI"
fi

verify_preserved_ui() {
    python3 - "$PANEL" "$WORK" <<'PY'
import hashlib,json,pathlib,subprocess,sys
panel,work=map(pathlib.Path,sys.argv[1:])
snap=json.loads((work/'preserved-ui.json').read_text())
known={s.removeprefix('+++ b/') for kind in ('old','prev','new') for s in (work/(kind+'.patch')).read_text().splitlines() if s.startswith('+++ b/')}
scope='hiddifypanel/admin_v2'
tracked=subprocess.check_output(['git','-C',str(panel),'diff','--name-only','HEAD','--',scope],text=True).splitlines()
untracked=subprocess.check_output(['git','-C',str(panel),'ls-files','--others','--exclude-standard','--',scope],text=True).splitlines()
if set(tracked+untracked)-known != set(snap):
    raise SystemExit('Admin UI changed during preparation; retry safely.')
for p in snap:
    for f in (panel/p,work/'new'/p):
        if not f.is_file() or f.is_symlink() or hashlib.sha256(f.read_bytes()).hexdigest()!=snap[p]:
            raise SystemExit('Preserved UI changed during preparation: '+p)
PY
}
verify_preserved_ui

bash -n "$WORK/candidate/tunnel-v2/install.sh"
bash -n "$WORK/candidate/tunnel-v2/install-panel-api.sh"
python3 -m py_compile "$WORK/candidate/tunnel-v2/manager.py" "$WORK/candidate/tunnel-v2/pair_api.py"
echo '=== CHECK SUPPORTED API ADAPTER ===' 
python3 - "$ADAPTER" "$WORK/candidate/reverse/control.py" <<'PY'
import hashlib,pathlib,sys
def sha(f):return hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest()
if sha(sys.argv[1]) not in {sha(sys.argv[2]),'2b12619dd18bff75f41726ab9264258b8f374ca6c27918d9932ef2631bd4d65d'}:
    raise SystemExit('Local API adapter differs; not overwritten.')
PY

# Render and validate without deploying any profiles, changing Pairing state,
# printing keys, or changing the existing selected exit.
preflight() {
    PYTHONPATH="$WORK/candidate/tunnel-v2" XRAY_LOCATION_ASSET="$WORK/candidate" \
      python3 - "$WORK/candidate/xray" <<'PY'
import json,pathlib,sys
import manager as m
m.XRAY=pathlib.Path(sys.argv[1])
profiles={p['id']:p for p in m.manifests()}
for f in (m.ROOT/'pairs').glob('p*.json'):
    pair=m.read(f)
    if pair.get('revoked'):continue
    for mode in pair['lanes']:
        q=profiles.get(pair['id']+'-'+mode)
        if q and q['egress']!=pair['egress']:
            raise SystemExit('Pairing egress mismatch — fix via owner before upgrade: '+pair['id'])
for p in profiles.values():
    if p.get('desired'):
        try:
            c,tag,port=m.rendered(p)
            m.validate(c)
        except Exception:
            raise SystemExit('Candidate rejected a desired profile: '+p['id']) from None
        print('Validated desired profile:',p['id'],tag)
PY
}
preflight

echo '=== BACKUP AND REVIEW ==='
while IFS= read -r P; do printf '%s\n' "$PANEL/$P"; done < "$BACK/source-paths" > "$BACK/paths"
printf '%s\n' "$LIVE" "$LIB" "$ADAPTER" \
    /etc/systemd/system/iranpro-tunnel-v2@.service \
    /etc/systemd/system/iranpro-tunnel-health@.service \
    /etc/systemd/system/iranpro-tunnel-v2-reconcile.service \
    /etc/systemd/system/iranpro-tunnel-v2-reconcile.timer >> "$BACK/paths"
# Show only path names, no secrets.
cat "$BACK/paths"
echo 'The panel will restart; reconciliation may restart individual tunnels if generated config changes.'
read -r -p 'Type YES to apply the verified update: ' CONFIRM </dev/tty
[[ "${CONFIRM^^}" == YES ]]
WAS_ACTIVE=$(systemctl is-active "$TIMER" || true)
MUTATED=0
PAUSED=0
LOCKS=0
wait_reconcile() {
    for _ in $(seq 1 155); do
        S=$(systemctl show "$RECONCILE" -p ActiveState --value)
        case "$S" in inactive|failed) return 0 ;; esac
        sleep 2
    done
    echo 'Reconcile did not become idle; aborting.' >&2
    return 1
}
rollback() {
    trap - ERR INT TERM
    set +e
    echo "UPDATE FAILED — restoring previous runtime and UI. Backup: $BACK" >&2
    if (( LOCKS )); then flock -u 10; flock -u 9; LOCKS=0; fi
    if (( MUTATED )); then
        systemctl stop "$TIMER"
        wait_reconcile
        while IFS= read -r P; do
            rm -rf -- "$P"
            if [[ -e "$BACK/files$P" ]]; then
                mkdir -p "$(dirname "$P")"
                cp -a "$BACK/files$P" "$P"
            fi
        done < "$BACK/paths"
        systemctl daemon-reload
        systemctl restart hiddify-panel
    fi
    if (( PAUSED )) && [[ "$WAS_ACTIVE" == active ]]; then systemctl start "$TIMER"; fi
}
trap 'rollback; exit 1' ERR INT TERM

if [[ "$WAS_ACTIVE" == active ]]; then
    PAUSED=1
    systemctl stop "$TIMER"
fi
wait_reconcile
# Same lock order as the scoped Pairing API. Hold during the final snapshot
# and installation, not across the panel restart or network health checks.
mkdir -p -m 700 "$STATE/pairs"
exec 9>>"$STATE/pairs/pair.lock" 10>>"$STATE/control.lock"
LOCKS=1
flock -w 45 -x 9
flock -w 45 -x 10
verify_preserved_ui
preflight
cp -a "$STATE" "$BACK/state"
while IFS= read -r P; do
    if [[ -e "$P" ]]; then cp -a --parents "$P" "$BACK/files/"; fi
done < "$BACK/paths"
MUTATED=1
bash "$WORK/candidate/tunnel-v2/install.sh" foreign "$WORK/candidate/xray" "$WORK/candidate"
bash "$WORK/candidate/tunnel-v2/install-panel-api.sh"
while IFS= read -r P; do
    install -m 644 "$WORK/new/$P" "$PANEL/$P"
done < "$BACK/source-paths"
chmod -R a+rX "$UI"
mv "$LIVE" "$BACK/previous-ui"
cp -a "$UI" "$LIVE"
runuser -u hiddify-panel -- test -r "$LIVE/.vite/manifest.json"
flock -u 10
flock -u 9
LOCKS=0
systemctl restart hiddify-panel
READY=0
for _ in $(seq 1 60); do
    if systemctl is-active --quiet hiddify-panel &&
       CODE=$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:9000/ 2>/dev/null) &&
       [[ "$CODE" =~ ^[234][0-9][0-9]$ ]]; then
        READY=1; echo "PANEL LISTENER READY: HTTP $CODE"; break
    fi
    sleep 3
done
test "$READY" = 1
if [[ "$WAS_ACTIVE" == active ]]; then
    systemctl start "$TIMER"
    systemctl is-active --quiet "$TIMER"
fi
trap - ERR INT TERM
echo 'HIDDIFY REVERSE V3 CANDIDATE UPDATE COMPLETE'
echo 'Health monitor samples need the selected test profile health process to be restarted; do not restart unrelated tunnels.'
echo "Backup: $BACK"
echo 'Verify the Reverse UI and an actual user TCP/UDP connection before migrating other panels.'
