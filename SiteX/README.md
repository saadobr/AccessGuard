# Connecter un site à AccessGuard

Site X est un client local indépendant du portail SOC. Lancez les deux projets depuis la racine de la solution, dans deux terminaux PowerShell.

```powershell
dotnet run --project .\AccessGuard\AccessGuard.csproj -c Release --launch-profile http
```

```powershell
dotnet run --project .\SiteX\SiteX.csproj -c Release --launch-profile http
```

Ouvrez http://127.0.0.1:5292 et choisissez **Se connecter**. Utilisez un compte AccessGuard actif. AccessGuard demande le code de l'application d'authentification si le compte utilise l'A2F. Après validation, la page privée se trouve sur Site X. Les deux hôtes utilisent des cookies distincts. Le portail SOC reste accessible sur http://localhost:5291.

## Enregistrer un site

La section `AccessGuard:Sites` associe un identifiant de client à un nom affiché, une adresse de retour fixe et des identifiants d'utilisateurs AccessGuard autorisés. Exemple de section de configuration pour un serveur HTTPS :

```json
{
  "AccessGuard": {
    "Sites": {
      "mon-site": {
        "Name": "Mon site",
        "Callback": "https://mon-site.example/connexion/retour",
        "UserIds": ["identifiant-Identity-du-compte-autorise"]
      }
    }
  }
}
```

L'autorisation pour tous les comptes actifs de Site X est limitée au développement avec une adresse de retour locale. Chaque site client doit intégrer le retour et créer sa propre session. Il peut associer le champ `subject` à ses comptes et à ses droits métier.

## Parcours d'intégration

1. Le serveur client génère un état et un vérificateur indépendants (32 octets aléatoires chacun, encodage base64url sans remplissage). Il les conserve dans la session du visiteur. Il calcule la preuve `challenge = base64url(SHA256(ASCII(verifier)))`.
2. Le navigateur ouvre `GET /connect/authorize` avec `client`, `state` et `challenge`. AccessGuard présente son formulaire et vérifie les facteurs, les blocages et l'autorisation pour le site.
3. En cas de succès, AccessGuard redirige uniquement vers l'adresse enregistrée du client, avec `state` et `code`. En cas de refus, le visiteur reste chez AccessGuard.
4. Le serveur client compare l'état avec celui de sa session, consomme cette corrélation, puis envoie `POST /connect/exchange` avec le corps JSON `{"client":"mon-site","code":"…","verifier":"…"}`. Un échange accepté renvoie `client` et `subject`. Le client ouvre sa session après avoir vérifié ces champs. Le code expire après 60 secondes et est utilisable une fois.

Le protocole de cette version est spécifique à AccessGuard. Les transactions temporaires sont en mémoire dans un seul processus. Un redémarrage impose de recommencer la connexion. Pour une exploitation multi-instance il faut un stockage partagé avec consommation atomique. Les mots de passe, codes A2F et vérificateurs doivent rester hors des journaux de déploiement. Configurer HTTPS et les mandataires de confiance selon l'hébergement pour que les contrôles IP voient l'adresse réelle du visiteur.

## Vérifications

```powershell
dotnet run --project .\tests\PartnerFlow\PartnerFlow.csproj -c Release
```

Le test utilise une base SQLite temporaire. Il couvre la permission par site, le second facteur, le blocage IP, le journal d'audit et la consommation du code de retour.
