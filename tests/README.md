# Tests de détection

## Périmètre

| Règles | Méthode de preuve |
|---|---|
| 100200, 100210 (payment-api) | Test automatique bloquant (`run_logtest.sh`) |
| 100110 → 100180 (Sysmon/Windows) | Événements réels archivés + revue structurelle |

## Pourquoi les règles Windows ne sont pas testées automatiquement

Les règles Windows de Wazuh descendent toutes de la règle 60000, qui exige
`<decoded_as>windows_eventchannel</decoded_as>`. Ce décodeur est compilé dans
`wazuh-analysisd` et n'est sélectionné que lorsque l'événement arrive par la file
d'attente d'un agent. Ni `wazuh-logtest` ni `wazuh-logtest-legacy` ne permettent
de reproduire ce chemin : `-l` (location) et `log_format` restent sans effet, et
l'événement est alors traité par le décodeur générique `json`, ce qui fait échouer
la racine de l'arbre.

Les fixtures Windows sont conservées dans `fixtures/` à titre de preuve des
événements réellement observés, mais ne sont pas exécutées.
