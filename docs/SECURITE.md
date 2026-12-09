# Sécurité de publication

**Ne jamais publier** les mots de passe Wi-Fi, identifiants MQTT réels, certificats privés et clés TLS, fichiers `events.db`, traces personnelles ou logs non anonymisés.

La version GitHub du firmware Kerim contient les placeholders suivants :
- `REPLACE_WITH_LOCAL_WIFI_PASSWORD`
- `REPLACE_WITH_LOCAL_MQTT_PASSWORD`
- `PASTE_YOUR_OWN_TEST_CERTIFICATE_PEM_HERE`
- `PASTE_YOUR_OWN_TEST_PRIVATE_KEY_PEM_HERE`

Remplacer ces valeurs **uniquement dans la copie locale de travail** ou dans un fichier de configuration exclu par `.gitignore`. Ne pas committer la version contenant les secrets. Le firmware défense nécessite des paramètres valides pour fonctionner en TLS ; le dépôt public ne prétend pas compiler un mode TLS opérationnel avec ces placeholders.

**Attention :** comme une clé privée de démonstration existait dans les fichiers de travail précédents, il faut la considérer exposée si elle a déjà été diffusée ; générer une nouvelle paire certificat/clé avant de rendre un dépôt public.

Le collecteur HTTP décrit ici est conçu pour un réseau de laboratoire isolé : pas d'authentification de l'API ni TLS sur HTTP. Ne pas exposer le port 8000 à Internet.
