# Fiche projet — SEE

**Titre :** Évaluation de la sécurité MQTT/MQTTS sur un banc Red Team / Blue Team M5Stack Tab5  
**Période :** décembre 2026  
**Équipe :** Evan Zigui (Red Team), Kerim Altinsoy (Blue Team), Othman Zaghdane (supervision)

**Problématique :** comment distinguer les effets de l'exposition d'un service MQTT, de l'authentification et du chiffrement sur la sécurité des échanges IoT ?

**Objectif :** tester trois configurations réelles au moyen de neuf scénarios et rapprocher les verdicts Pentest des événements serveur.

**Matériel et technologies :** 2× M5Stack Tab5 ESP32-P4 ; Arduino/C++ ; Wi-Fi ; MQTT 3.1.1 ; mbedTLS ; LittleFS ; Python 3 ; HTTP ; SQLite ; HTML/CSS/JavaScript.

**Livrables :** client Tab5 Evan, serveur Tab5 Kerim, collecteur Python, dashboard, codes source, documentation, démonstration.

**Résultats observés :** accès anonyme et publication possible en mode OPEN ; refus d'accès non authentifié en mode AUTH ; négociation TLS 1.2 et contrôle de l'authentification MQTT en mode MQTTS. Les confirmations fines exigent une preuve de réception côté serveur.

**Limites :** TLS 1.3 non démontré ; ACL par topic non déployées en mode 2 ; corrélation dépendante des identifiants de message disponibles.

**Améliorations :** ACL, validation renforcée des certificats, TLS 1.3 quand supporté, authentification du collecteur, corrélation par ID partagé et horodatages synchronisés.
