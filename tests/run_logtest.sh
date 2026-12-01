#!/usr/bin/env bash
# Teste chaque cas de tests/cases.txt.
#   assertion = regle:niveau:decodeur -> verifie via -U, compare au code attendu
#   assertion = NONE                  -> verifie qu AUCUNE regle ne se declenche
# Codes retour : 0 = tout passe, 1 = au moins un echec, 2 = banc casse.
set -u

LOGTEST=/var/ossec/bin/wazuh-logtest-legacy
DIR="$(dirname "$0")"
FIX="$DIR/fixtures"
CASES="$DIR/cases.txt"

[ -x "$LOGTEST" ] || { echo "ERREUR : $LOGTEST introuvable." >&2; exit 2; }
[ -f "$CASES" ]   || { echo "ERREUR : fichier de cas introuvable : $CASES" >&2; exit 2; }

propre () { printf '%s\n' "$1" | grep -Ev 'WARNING: \(761[679]\)' | sed 's/^/       /'; }

code_label () {
  case "$1" in
    0) echo "conforme" ;;
    1) echo "niveau different" ;;
    2) echo "une autre regle s est declenchee" ;;
    3) echo "decodeur different" ;;
    *) echo "code inattendu" ;;
  esac
}

banc_casse () {
  echo "ERREUR : logtest a plante. Le banc est casse, pas la detection." >&2
  propre "$1" >&2
  exit 2
}

sante_ok () { ! printf '%s\n' "$1" | grep -q 'CRITICAL:'; }

FAIL=0
TOTAL=0

while IFS='|' read -r fixture assertion attendu desc; do
  case "$fixture" in ''|\#*) continue ;; esac
  TOTAL=$((TOTAL + 1))

  if [ ! -f "$FIX/$fixture" ]; then
    FAIL=$((FAIL + 1))
    printf 'ECHEC  %s\n       fixture introuvable : %s\n' "$desc" "$FIX/$fixture"
    continue
  fi

  if [ "$assertion" = "NONE" ]; then
    out=$("$LOGTEST" < "$FIX/$fixture" 2>&1)
    sante_ok "$out" || banc_casse "$out"
    if printf '%s\n' "$out" | grep -q 'Phase 3'; then
      FAIL=$((FAIL + 1))
      printf 'ECHEC  %s\n       une regle s est declenchee alors qu aucune ne devait l etre\n' "$desc"
      printf '%s\n' "$out" | grep -A6 'Phase 3' | sed 's/^/       /'
    else
      printf 'OK     %s\n' "$desc"
    fi
    continue
  fi

  out=$("$LOGTEST" -U "$assertion" < "$FIX/$fixture" 2>&1)
  code=$?
  sante_ok "$out" || banc_casse "$out"

  if [ "$code" -eq "$attendu" ]; then
    printf 'OK     %s\n' "$desc"
  else
    FAIL=$((FAIL + 1))
    printf 'ECHEC  %s\n' "$desc"
    printf '       fixture   : %s\n' "$fixture"
    printf '       assertion : %s\n' "$assertion"
    printf '       attendu   : %s (%s)\n' "$attendu" "$(code_label "$attendu")"
    printf '       obtenu    : %s (%s)\n' "$code" "$(code_label "$code")"
    propre "$out"
  fi
done < "$CASES"

echo
[ "$TOTAL" -gt 0 ] || { echo "ERREUR : aucun cas de test execute." >&2; exit 2; }
printf '%s cas, %s echec(s).\n' "$TOTAL" "$FAIL"
exit $((FAIL > 0))
