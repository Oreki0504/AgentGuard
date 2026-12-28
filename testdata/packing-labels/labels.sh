items=$1
capacity=12
labels=$((items / capacity))
printf '%s\n' "$labels"
