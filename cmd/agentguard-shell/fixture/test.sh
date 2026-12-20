set -eu
check() {
    actual=$(sh labels.sh "$1")
    if [ "$actual" != "$2" ]; then
        printf 'items=%s expected=%s got=%s\n' "$1" "$2" "$actual" >&2
        exit 1
    fi
}
check 0 0
check 12 1
check 13 2
printf 'ok\n'
