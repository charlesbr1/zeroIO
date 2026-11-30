# Sockets de flux et mise à niveau TLS

[English](stream-and-tls.md) · **Français**

Cette proposition décrit l’intégration de TCP, des sockets Unix et de la mise à niveau TLS dans la future interface `Io`. Elle reprend le même modèle de propriété des buffers et de distribution des événements pour les transports en flux.

## TCP et sockets Unix

Les serveurs et clients TCP fourniraient des flux d’octets fiables sur IP. Les sockets Unix en mode flux réutiliseraient le moteur de flux pour l’IPC local, par exemple pour joindre une base de données ou un service sur la même machine. Le socket d’écoute accepterait un chemin et permettrait de configurer la file de connexions et les buffers d’écriture.

| Opération | Interface proposée |
| --- | --- |
| Écouter en TCP ou se connecter à un pair TCP | `tcp_listen`, `tcp_connect` |
| Écouter sur un chemin de socket Unix | `uds_listen`, `uds_listen_with` |
| Se connecter à un socket Unix local | `uds_connect` |
| Recevoir des octets d’un flux | `Event::StreamFrame` |

Le moteur publierait les octets reçus sous forme d’événements empruntés. L’application reconstitue les limites de ses messages dans le flux. Les buffers d’écriture géreraient les envois partiels et la contre-pression. Les événements conserveraient l’identité du protocole et chaque sens du flux pourrait se fermer séparément. Les options de socket restent propres au transport sous-jacent.

La préparation d’un socket Unix couvrirait la validation du chemin, les permissions et les fichiers déjà présents. Les tests proposés couvrent les échanges locaux, les connexions simultanées, les chemins invalides et la réécoute. La prise en charge du backend serait validée sur chaque système. [Recette d’écho TCP](../book/recipes/36b-tcp-echo.md) · [Proposition pour `Io`](PLAN-STEP173-ZERO-IO-RENAME-API.md)

## Passage à TLS sur une connexion ouverte

Certains protocoles applicatifs négocient le passage à TLS après avoir ouvert une connexion en clair. SMTP utilise STARTTLS et le FTPS explicite utilise `AUTH TLS` sur la connexion de contrôle. Les opérations proposées `tls_upgrade` côté client et `tls_accept_upgrade` côté serveur démarrent la négociation TLS sur cette même connexion TCP, une fois la mise à niveau négociée par l’application.

1. L’application échange la commande et la réponse en clair, puis confie le flux à la négociation TLS.
2. Le transport effectue la négociation avec les certificats et la politique de vérification configurés et applique un délai maximal réglable.
3. Après la négociation, les lectures remettent des octets déchiffrés à l’application et les écritures passent par le backend TLS choisi.

La conception portable utilise `rustls` pour traiter les enregistrements TLS en espace utilisateur. Sous Linux, les clés déjà négociées pourraient être confiées à kTLS si les capacités du noyau et les paramètres de la connexion le permettent. Le flux continue via `rustls` si le transfert est indisponible. TLS dès l’établissement de la connexion et le rechargement des certificats font l’objet de conceptions distinctes.

Les validations couvrent les certificats invalides, les délais dépassés, les demandes de mise à niveau répétées, les enregistrements TLS fragmentés et l’équivalence des flux entre le chemin en espace utilisateur et celui du noyau. [SMTP](../book/recipes/50-smtp.md) · [FTP et FTPS](../book/recipes/51-ftp.md) · [Rechargement des certificats](../book/recipes/43-tls-hot-reload.md)

[Référence réseau](../book/reference/network-scope.fr.md) · [Index des conceptions](README.md)
