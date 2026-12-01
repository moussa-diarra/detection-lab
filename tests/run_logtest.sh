#!/usr/bin/env bash
# Teste chaque cas de tests/cases.txt.
#   assertion = regle:niveau:decodeur  -> verifie via -U, compare au code attendu
#   assertion = NONE                   -> verifie qu'AUCUNE regle ne se declenche
# Codes retour : 0 = tout passe, 1 = au moins un echec, 2 = banc casse.
set -u

LOGTEST=/var/ossec/bin/wazuh-logtest-legacy
DIR="$(dirname "$0")"
FIX="$DIR/fixtures"
CASES="$DIR/cases.txt"

[ -x "$LOGTEST" ] || { echo "ERREUR : $LOGTEST introuvable." >&2; exit 2; }
[ -f "$CASES" ]   || { echo "ERREUR : fichier de cas introuvable : $CASES" >&2; exit 2; }

code_label () {
  case "$1" in
    0) echo "conforme" ;;
    1) echo "niveau different" ;;
    2) echo "une autre regle s est declenchee" ;;
    3) echo "decodeur different" ;;
    255) echo "aucune regle declenchee (erreur interne de -U)" ;;
    *) echo "code inattendu" ;;
  esac
}

FAIL=0
TOTAL=0

fail_case () {   # $1=description
  FAIL=$((FAIL + 1))
  printf 'ECHEC  %s\n' "$1"
}

while IFS='|' read -r fixture assertion attendu desc; do
  case "$fixture" in ''|\#*) continue ;; esac

  TOTAL=$((TOTAL + 1))

  if [ ! -f "$FIX/$fixture" ]; then
    fail_case "$desc"
    printf '       fixture introuvable : %s\n' "$FIX/$fixture"
    continue
  fi

  if [ "$assertion" = "NONE" ]; then
    out=$("$LOGTEST" < "$FIX/$fixture" 2>&1)
    if printf '%s\n' "$out" | grep -q 'Phase 3'; then
      fail_case "$desc"
      printf '       une regle s est declenchee alors qu aucune ne devait l etre\n'
      printf '%s\n' "$out" | grep -A6 'Phase 3' | sed 's/^/       /'
    else
      printf 'OK     %s\n' "$desc"
    fi
    continue
  fi

  out=$("$LOGTEST" -U "$assertion" < "$FIX/$fixture" 2>&1)
  code=$?

  if [ "$code" -eq "$attendu" ]; then
    printf 'OK     %s\n' "$desc"
  else
    fail_case "$desc"
    printf '       fixture   : %s\n' "$fixture"
    printf '       assertion : %s\n' "$assertion"
    printf '       attendu   : %s (%s)\n' "$attendu" "$(code_label "$attendu")"
    printf '       obtenu    : %s (%s)\n' "$code" "$(code_label "$code")"
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
done < "$CASES"

echo
[ "$TOTAL" -gt 0 ] || { echo "ERREUR : aucun cas de test execute." >&2; exit 2; }
printf '%s cas, %s echec(s).\n' "$TOTAL" "$FAIL"
exit $((FAIL > 0))
