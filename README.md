# Personne 3 - Détection et analyse des risques

Complément au dépôt académique de l'équipe, destiné exclusivement au labo VMware VMnet2 isolé.
Les captures de la Personne 2 sont reproduites à l'identique dans le dossier voisin `captures/`. Le dossier `detection/` peut être copié directement dans le dépôt d'origine, sans modifier le Docker Compose, BIND9 ou les scripts de la Personne 2.

## Résultat immédiat (Windows ou Ubuntu)

1. Ouvrir `dashboard/index.html` dans le navigateur : les données réelles sont déjà intégrées, sans serveur ni Internet. Filtres, recherche, pagination et CSV fonctionnent localement.
2. Consulter `report/rapport_personne3.pdf` ou la version Markdown éditable.
3. Vérifier `results/summary.json`, `results/alerts.csv` et `results/tests.txt`.

## Reproduire l'analyse Python

À partir de `lab/` :

```bash
python3 detection/scripts/analyze.py
python3 detection/scripts/test_detection.py
python3 detection/scripts/build_dashboard.py
```

Sous Windows, remplacer `python3` par `python` ou `py -3`. Aucune dépendance externe. Le parseur prend en charge PCAP Ethernet classique, ARP et IPv4/UDP (DNS et DHCP). Il ne réassemble pas la fragmentation IP, TCP, ni les protocoles chiffrés. Pour un PCAPNG, utiliser Wireshark pour exporter en PCAP classique. Le détecteur compare les résultats à `baseline.json`, calibré sur la configuration et les annonces cohérentes des captures. Vérifier/actualiser les MAC à chaque redéploiement du labo.

Pour analyser des fichiers supplémentaires :

```bash
python3 detection/scripts/analyze.py captures/arp_before.pcap captures/dns_attack.pcap captures/dhcp_attack.pcap
python3 detection/scripts/build_dashboard.py
```

Ne passer le fichier DHCP que lorsqu'il existe. Si un DHCP légitime est ajouté, renseigner son IP dans `authorized_dhcp` et adapter la règle 1000003. Le script et les résultats ne généralisent pas à un réseau de production.

## Suricata : exécuter sur la VM Ubuntu

```bash
sudo apt update
sudo apt install suricata tshark jq -y
cd lab
bash detection/scripts/run_suricata.sh
```

La commande teste les trois règles puis rejoue chaque capture séparément. Les journaux `fast.log` et `eve.json` apparaissent dans des dossiers horodatés par exécution sous `detection/results/suricata/`. En cas d'offloading de checksum confirmé, relancer avec `IGNORE_CHECKSUMS=1 bash detection/scripts/run_suricata.sh` (uniquement pour l'analyse hors ligne).
Pour analyser la capture DNS seule : `bash detection/scripts/run_suricata.sh captures/dns_attack.pcap`.

SID | Indicateur | Résultat attendu
---|---|---
1000001 | Réponse DNS UDP bank.lab.test vers 172.20.0.66 | 14 trames correspondent aux octets de la signature ; nombre d'alertes Suricata à valider
1000002 | Réponse DNS UDP issue d'une IP différente de .53 | 0 trame dans la capture DNS : IP source .53 usurpée
1000003 | Message serveur DHCP sur VMnet2 sans serveur autorisé | Pas de validation expérimentale

Le moteur Suricata n'est pas disponible dans l'environnement qui a préparé ces fichiers ; les résultats Python sont réels et les règles ont été relues, mais ne sont pas présentées comme des alertes Suricata exécutées. Le parseur DNS utilise les enregistrements A structurés, tandis que la règle 1000001 est une signature binaire ciblée. Les règles n'intègrent volontairement pas de règle ARP non portable. La corrélation ARP se fait par Python/TShark.

## Vérification indépendante avec TShark

```bash
tshark -r captures/arp_before.pcap -Y 'arp.src.proto_ipv4 == 172.20.0.53 && arp.src.hw_mac == 00:0c:29:88:82:81' | wc -l
tshark -r captures/arp_before.pcap -Y 'arp.src.proto_ipv4 == 172.20.0.10 && arp.src.hw_mac == 00:0c:29:88:82:81' | wc -l
tshark -r captures/dns_attack.pcap -Y 'dns.flags.response == 1 && dns.qry.name == "bank.lab.test" && dns.a == 172.20.0.66' | wc -l
```

Résultats issus de Python : 750, 749, 14 (à confirmer avec TShark).
Attention : le fichier `arp_before.pcap` contient déjà des annonces usurpées ; il ne représente pas une baseline sans attaque.

## Surveillance en direct (optionnelle)

Sur lab-host, depuis le dossier `lab/`, avec les conteneurs déjà opérationnels :

```bash
PID=$(docker inspect -f '{{.State.Pid}}' victim)
sudo nsenter -t "$PID" -n ip -br addr
sudo nsenter -t "$PID" -n suricata -c /etc/suricata/suricata.yaml -S "$(pwd)/detection/rules/lab.rules" -i eth0
```

Adapter l'interface, utiliser uniquement le segment VMnet2 isolé. Pour observer les échanges récursifs du résolveur, capturer aussi dans l'espace réseau de `resolver`. Une sonde sur la seule interface parente macvlan n'assure pas une visibilité complète.

## Restant à valider avec le groupe

- Nouvelle capture strictement normale (DNS, ARP), avant toute attaque.
- Rejouer les PCAP avec Suricata, conserver les journaux authentiques.
- Rogue DHCP : demander la capture témoin, un client DHCP de test et les adresses du serveur légitime s'il existe. Le fichier n'a pas été fourni.
- Cache poisoning : demander une preuve d'un enregistrement incorrect persistant dans le cache du résolveur en résolution récursive ; la zone locale est autoritative. Les captures présentes prouvent la falsification DNS, pas l'empoisonnement du cache.
- Actualiser le rapport et le dashboard si des preuves sont ajoutées.

## Intégration Git

Copie uniquement le dossier `detection/` dans le dossier `lab/` de ton clone Git. Les captures existent déjà dans le dépôt ; ne les remplace pas si tes collègues les ont mises à jour.
Depuis la racine du dépôt :

```bash
git switch -c detection-risques
git add lab/detection
git commit -m "Ajout détection IDS, analyse PCAP et rapport des risques"
git push -u origin detection-risques
```

Le push est à réaliser par l'étudiant depuis son compte et son dépôt autorisé. Aucun changement sur GitHub n'a été effectué ici.
