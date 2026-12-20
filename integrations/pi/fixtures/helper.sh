#!/bin/sh
set -eu

# A wire fixture only. Never evaluate received text. Record exact frames to
# the test's private directory so retries and fallback can be detected.
[ -z "${OPENAI_API_KEY+x}${HOME+x}${DBUS_SESSION_BUS_ADDRESS+x}" ] || exit 2
if [ "$#" -ge 3 ]; then
    printf '%s\n' "$3"
else
    printf '%s\n' '{"op":"ready","workspace_access":"read_only","default_timeout_s":600,"max_timeout_s":3600,"max_script_bytes":16344}'
fi
while IFS= read -r line; do
    if [ "${2:-0}" = committed ]; then trap 'exit 0' TERM; fi
    printf '%s\n' "$line" >> "$1"
    case "$line" in
        '{"op":"cancel"}') exit 1 ;;
        '{"op":"finish"}')
            if [ "${2:-0}" = wait ]; then exec sleep 5; fi
            if [ "${2:-0}" = committed ]; then sleep 1; exit 1; fi
            exit "${2:-0}"
            ;;
        *'"workspace_access":"read_write"'*)
            printf '%s\n' '{"decision":"DENY","reason":"workspace_access_exceeded","outcome":"not_started","task_id":"private","subject_id":"private"}'
            ;;
        *'"script":"disconnect"'*) exit 0 ;;
        *'"script":"malformed"'*) printf '%s\n' 'not a reply' ;;
        *'"script":"invalid"'*) printf '%s\n' '{"decision":"ALLOW","reason":"ok","outcome":"succeeded"}' ;;
        *'"script":"mismatch"'*) printf '%s\n' '{"decision":"ALLOW","granted_access":"read_write","reason":"request_canceled","outcome":"not_started"}' ;;
        *'"script":"missing"'*) printf '%s\n' '{"decision":"ALLOW","reason":"request_canceled","outcome":"not_started"}' ;;
        *'"script":"block"'*) : ;;
        *'"script":"escaped'*)
            printf '%s' '{"decision":"ALLOW","granted_access":"read_only","reason":"guest_exited","outcome":"succeeded","execution":{"stdout":"'
            awk 'BEGIN { for (i = 0; i < 65536; i++) printf "\\u0001" }'
            printf '%s' '","stderr":"'
            awk 'BEGIN { for (i = 0; i < 65536; i++) printf "\\u0001" }'
            printf '%s\n' '","stdout_truncated":false,"stderr_truncated":false,"exit_code":0}}'
            ;;
        *'"script":"failure"'*)
            printf '%s\n' '{"decision":"ALLOW","granted_access":"read_only","reason":"startup_failed","outcome":"runtime_failed","execution":{"stdout":"","stderr":"","exit_code":-1,"stdout_truncated":false,"stderr_truncated":false}}'
            ;;
        *)
            case "$line" in
                *'"workspace_access":"none"'*) access=none ;;
                *) access=read_only ;;
            esac
            printf '%s' '{"decision":"ALLOW","granted_access":"'"$access"'","reason":"guest_exited","outcome":"succeeded","execution":{"stdout":"'
            awk 'BEGIN { for (i = 0; i < 20000; i++) printf "a" }'
            printf '%s\n' '","stderr":"message","stdout_truncated":false,"stderr_truncated":true,"exit_code":0},"task_id":"private","subject_id":"private"}'
            ;;
    esac
done
exit 1
