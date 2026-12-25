#!/bin/sh
# Checks the State and Evidence columns of docs/parity-compat.md:
#
#   1. every row has all its columns, and every `phase1` row has a state;
#   2. a state is one of works, partial, missing (`-` only outside phase 1);
#   3. works and partial name evidence, missing names an issue (#n) or says "no issue";
#   4. works names at least one test or route, not only a source file;
#   5. every evidence in backticks exists: a file or directory, a Rust test function in the
#      named file, or a route whose path the sources name (the method is not checked).
#
# It cannot tell whether a test proves the claim. Usage: sh docs/check-parity.sh
# Exit 0 when everything holds, 1 when a row is wrong, 2 when the check cannot run.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
doc=docs/parity-compat.md
cd "$root"

if [ ! -f "$doc" ] || [ ! -d crates ]; then
    echo "check-parity: $root has no $doc or no crates/" >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 2' HUP INT TERM

# Splits the matrix rows. Output, tab separated: line, id, state, evidence item (one per line).
# Errors of the table itself go to $work/errors.
awk -F'|' -v errors="$work/errors" -v items="$work/items" -v counts="$work/counts" '
function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
function bad(text) { print "line " NR ": " id ": " text > errors }
BEGIN { printf "" > errors; printf "" > items; matrix = 0; rows = 0 }
/^\| Capability / {
    matrix = 1
    id = "table header"
    if (NF != 9 || trim($7) != "State" || trim($8) != "Evidence")
        bad("expected the columns State and Evidence at the end")
    next
}
!/^\|/ { matrix = 0; next }
!matrix || /^\|---/ { next }
{
    id = trim($2)
    if (id !~ /^`[A-Z]+-[0-9]+`/) { bad("the row does not start with a capability ID"); next }
    sub(/^`/, "", id); sub(/`.*$/, "", id)
    if (seen[id]++) bad("the ID is used twice")
    if (NF != 9) { bad("expected 7 columns, found " (NF - 2) " (a | inside a cell?)"); next }
    target = trim($5); state = trim($7); evidence = trim($8)
    if (state == "" || state == "-") {
        if (target == "`phase1`") bad("a phase1 row has no state")
        else if (evidence != "-") bad("evidence without a state")
        next
    }
    if (state != "works" && state != "partial" && state != "missing") {
        bad("state \"" state "\" is not works, partial or missing")
        next
    }
    rows++; count[state]++
    n = split(evidence, part, "`")
    if (n % 2 == 0) { bad("unbalanced backticks in the evidence"); next }
    proof = 0
    for (i = 2; i <= n; i += 2) {
        print NR "\t" id "\t" part[i] > items
        if (part[i] ~ /::/ || part[i] ~ /^[A-Z]+ \//) proof = 1
    }
    if (state == "missing") {
        if (evidence !~ /#[0-9]/ && evidence !~ /no issue/)
            bad("missing needs an issue number (#n) or \"no issue\"")
    } else if (n < 3) bad(state " needs evidence in backticks")
    else if (state == "works" && !proof) bad("works needs a test or a route, not only a file")
}
END {
    print "check-parity: " rows " rows: works " count["works"] + 0 ", partial " \
        count["partial"] + 0 ", missing " count["missing"] + 0 > counts
    if (rows == 0) { NR = 0; id = "matrix"; bad("no row with a state was found") }
}
' "$doc"

# Succeeds when file $1 has a function $2 that carries a test attribute.
has_test() {
    awk -v name="$2" '
        /^[ \t]*#\[([a-z_]+::)*test/ { armed = 1; next }
        /^[ \t]*(pub(\([a-z]+\))? +)?(async +)?fn +/ {
            line = $0
            sub(/^.*fn +/, "", line); sub(/[^A-Za-z0-9_].*$/, "", line)
            if (armed && line == name) { found = 1; exit }
            armed = 0
        }
        END { exit found ? 0 : 1 }
    ' "$1"
}

# Succeeds when a source file names route $1 as a string literal.
has_route() {
    find crates -type f -name '*.rs' -exec grep -lF "\"$1\"" {} + | grep -q .
}

tab=$(printf '\t')
while IFS="$tab" read -r line id item; do
    case $item in
    crates/*.rs::*)
        file=${item%%::*}
        name=${item##*::}
        if [ ! -f "$file" ]; then
            echo "line $line: $id: evidence file does not exist: $file"
        elif ! has_test "$file" "$name"; then
            echo "line $line: $id: no test function $name in $file"
        fi
        ;;
    crates/*)
        [ -e "$item" ] || echo "line $line: $id: evidence path does not exist: $item"
        ;;
    "GET /"* | "POST /"* | "PUT /"* | "PATCH /"* | "DELETE /"* | "HEAD /"*)
        has_route "${item#* }" || echo "line $line: $id: no source file names the route: $item"
        ;;
    *)
        echo "line $line: $id: evidence is not a path, path.rs::test or METHOD /route: $item"
        ;;
    esac
done <"$work/items" >>"$work/errors"

if [ -s "$work/errors" ]; then
    cat "$work/errors" >&2
    echo "check-parity: FAILED, $(grep -c . "$work/errors") problem(s) in $doc" >&2
    exit 1
fi
cat "$work/counts"
echo "check-parity: OK"
