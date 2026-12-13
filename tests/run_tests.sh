#!/bin/sh
# Runs the link scenarios against the real relay_server.py.
# Pinggy is replaced by tests/fake_tunnel.py (no internet used).
# Logs go to $SB_TEST_LOGS (default: a fresh temp folder).
# ONLY="noisy retype" runs just those scenarios.
# SB_RELAY / SB_HOST_TEST run another relay_server.py / test binary (version
# mixing checks); SB_NO_PROGRESS=1 when one end is 0.3 (no progress frames).
here=$(cd "$(dirname "$0")/.." && pwd)
logs=${SB_TEST_LOGS:-$(mktemp -d)}
mkdir -p "$logs"
bin=${SB_HOST_TEST:-$here/build/host_test}
relay_py=${SB_RELAY:-$here/relay_server.py}
fails=0
set -f  # relay arguments are split on spaces; file names with [ID][vVERSION] must not glob
port=56100

# scenario NAME MIB RATE HOSTSCENARIO MIN_RECONNECTS MIN_MOVES RELAY_ARGS FAR [FAKE_ENV...]
# FAR: which console is far away, on the (fake) tunnel: S, R, or - (both on the LAN).
scenario() {
    name=$1 mib=$2 rate=$3 hs=$4 minr=$5 minm=$6 rargs=$7 far=$8
    case " ${ONLY:-$name} " in *" $name "*) ;; *) return ;; esac
    shift 8
    port=$((port + 1))
    addr="$logs/$name.addr"
    rm -f "$addr"
    env "$@" SHAREBRIDGE_TUNNEL_CMD="python3 -I $here/tests/fake_tunnel.py {port}" \
        python3 -I "$relay_py" $rargs --room 4321 --address-file "$addr" "$port" \
        >"$logs/$name.relay.log" 2>&1 &
    relay=$!
    sleep 1
    sender="127.0.0.1:$port" receiver="127.0.0.1:$port"
    case "$far" in S) sender="@$addr" ;; R) receiver="@$addr" ;; esac
    if "$bin" "$sender" "$receiver" "$mib" "$rate" "$hs" "$minr" "$minm" \
        2>"$logs/$name.apps.log" | sed "s/^[a-z-]*:/$name:/" | tee -a "$logs/summary.txt"; then :; fi
    kill "$relay" 2>/dev/null
    wait "$relay" 2>/dev/null
    if grep -q -e Traceback -e "never retrieved" "$logs/$name.relay.log"; then
        echo "$name: FAIL: the relay logged a Python error" | tee -a "$logs/summary.txt"
    fi
    if ! tail -n 1 "$logs/summary.txt" | grep -q PASS; then
        fails=$((fails + 1))
        echo "  -> see $logs/$name.apps.log and $logs/$name.relay.log"
    fi
}

echo "logs: $logs"
: >"$logs/summary.txt"
# 0. The relay's decoder of the consoles' own protocol (unit test).
if [ -z "$ONLY" ]; then
    python3 -I "$here/tests/tap_test.py" | tee -a "$logs/summary.txt"
    tail -n 1 "$logs/summary.txt" | grep -q PASS || fails=$((fails + 1))
fi
# The receiving console's system always connects to the relay itself (1.0), so
# tunnel trouble is tested on the far SENDING console, whose app keeps the link.
# 1. Both consoles on the LAN, nothing goes wrong. Full speed.
scenario plain 256 0 plain 0 0 "" -
# 2. Far console on a tunnel that expires after 14 s; the relay replaces it every 6 s.
scenario rotation 96 3 plain 0 3 "--tunnel --rotate-minutes 0.1" S FAKE_LIFETIME=14
# 3. The tunnel resets every connection every 5 s (same address stays).
scenario drops 64 3 plain 3 0 "--tunnel --rotate-minutes 0" S FAKE_DROP_EVERY=5
# 4. The path goes silent without closing: found by the 15 s liveness check.
scenario freeze 48 3 plain 1 0 "--tunnel --rotate-minutes 0" S FAKE_FREEZE_AT=6
# 5. The tunnel expires and no second one could be opened in time: the relay
#    opens a new one, the user types the new address on the far console.
scenario retype 48 3 retype 1 0 "--tunnel --rotate-minutes 0" S FAKE_LIFETIME=8
# 6. The receiving app stops running for 20 s (HOME menu) mid-transfer: its
#    system's own connection to the relay carries on regardless, and the app
#    finds the transfer done when it comes back.
scenario suspend 64 3 suspend 0 0 "" -
# 7. The sending console's (LAN) connection to the relay is reset once.
scenario kill-sender 64 3 kill-sender 1 0 "" -
# 8. The receiving system is slow; the relay's 32 MiB buffer fills and holds.
scenario slow-reader 128 4 slow-reader 0 0 "" -
# 9. Like 5, but the tunnel program prints screen-redraw status output with no
#    line ends (seen from real Pinggy). The relay must keep reading it and
#    still notice when the tunnel ends.
scenario noisy 48 3 retype 1 0 "--tunnel --rotate-minutes 0" S FAKE_LIFETIME=8 FAKE_NOISE=1
# 10. The far console RECEIVES through the tunnel: its system connects to the
#     relay through the tunnel too.
scenario tunnel-direct 64 3 plain 0 0 "--tunnel --rotate-minutes 0" R
# 11. The receiving console's link to the relay is reset at 40%: it reconnects;
#     its system's own connection carries on.
scenario relay-direct-kill 64 3 relay-direct-kill 1 0 "" -
# 12. A console sleeps: its system drops the transfer. Both sides must stop
#     (1.0: no resume; the user starts again) and nobody may hang.
scenario sleep-receiver 64 3 sleep-receiver 0 0 "" -
scenario sleep-sender 64 3 sleep-sender 0 0 "" -
# 13. No sending console; the relay sends a (synthetic) update file. The
#     stand-in for the receiving console's system speaks the real protocol and
#     checks every answer (tests/make_test_nsp.py writes the file and the plan).
case " ${ONLY:-pc-serve} " in *" pc-serve"*)
    python3 -I "$here/tests/make_test_nsp.py" "$logs/nsp" >/dev/null
    export SB_PLAN="$logs/nsp/plan.txt"
    pcargs="--serve $logs/nsp/update.nsp --keys $logs/nsp/test.keys"
    scenario pc-serve 1 0 pc-serve 0 0 "$pcargs" -
    # 14. The same update without prod.keys (ID and version from the file name).
    nokeys="--serve $logs/nsp/TestGame[0100ABCD12340800][v327680].nsp"
    scenario pc-serve-nokeys 1 0 pc-serve 0 0 "$nokeys" -
    # 15. The same, to a far console through the tunnel.
    scenario pc-serve-tunnel 1 0 pc-serve 0 0 "$pcargs --tunnel --rotate-minutes 0" R
    unset SB_PLAN ;;
esac
# 16. 0.5 --dump: a stand-in sending console sends an update; the relay saves it as
#     an NSP (byte-identical), and again when the console refuses the ticket.
#     0.6: also without prod.keys, from a 0.5 console, and a Switch 2 format update
#     (tests/dump_test.py lists the cases).
case " ${ONLY:-dump} " in *" dump "*)
    python3 -I "$here/tests/dump_test.py" "$logs/dump" 56600 | tee -a "$logs/summary.txt"
    tail -n 1 "$logs/summary.txt" | grep -q PASS || fails=$((fails + 1)) ;;
esac

# 17. 1.0 security: wrong room codes, guessing, connection floods, stray
#     connections, broken or hostile update files.
case " ${ONLY:-security} " in *" security "*)
    python3 -I "$here/tests/security_test.py" 56900 | tee -a "$logs/summary.txt"
    tail -n 1 "$logs/summary.txt" | grep -q PASS || fails=$((fails + 1)) ;;
esac

echo
cat "$logs/summary.txt"
[ "$fails" -eq 0 ] && echo "ALL PASSED" || echo "$fails FAILED"
exit "$fails"
