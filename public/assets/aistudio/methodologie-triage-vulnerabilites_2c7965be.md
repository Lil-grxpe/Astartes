# Méthodologie de triage — Sandbox + Playbooks + RAG reverse

## 1. Les trois approches

Renommées pour éviter toute ambiguïté avec des labels numériques.

### A. Confiance-d'abord (défaut)
**Confiance → (Fonction ∥ Entrée) en parallèle.**
- Cartographier la frontière de confiance : origine des données (client/externe), signatures, tokens, headers, flags, IPC.
- Critère de sortie de cette passe : liste de ≤5 points d'entrée non fiables, chacun avec au moins un indicateur de confiance identifié.
- Si ce critère est atteint → lancer en parallèle l'analyse fonctionnelle (quelles actions sont atteignables) et l'analyse d'entrée (fuzzing/parsing cassé) uniquement sur ces points.
- Usage : cible lisible, code ou API structurés, specs dispo.

### B. Bruit-d'abord
**Entrée → Fonction → Confiance.**
- Cherche d'abord ce qui plante ou réagit bizarrement, remonte vers la fonction appelée, puis vers ce qui lui fait confiance.
- Usage : binaire obfusqué, code natif, cible opaque où la frontière de confiance n'est pas visible directement.

### C. Impact-d'abord
**Fonction → Confiance → Entrée.**
- Part de la fonctionnalité la plus critique (paiement, admin, export, reset mdp), vérifie comment elle fait confiance, puis tente de casser l'entrée seulement si la porte semble mal fermée.
- Usage : tu connais déjà la cible fonctionnelle précise, tu veux économiser du budget en ne creusant pas toute l'app.

### Règle de bascule
- Passe A concluante + rien trouvé → couverture confirmée → cible suivante.
- Passe A floue (pas de frontière identifiable en budget raisonnable) → basculer vers B ou C sur la **même cible** avant d'abandonner.
- Une découverte en branche Entrée qui ressemble à un bypass d'auth doit être recoupée avec l'hypothèse de Confiance avant clôture (ne pas classer trop vite comme "simple bug d'entrée").

## 2. Implémentation dans le sandbox

- **Playbook = procédure, pas une réponse.** Chaque playbook décrit des étapes et des critères de sortie/bascule, jamais d'exemples de failles déjà trouvées sur une cible réelle — sinon le modèle "confirme" une hypothèse au lieu de chercher.
- **Isolation séquentielle du RAG** : le RAG reverse reste inaccessible pendant la cartographie de confiance (passe A étape 1). Il n'est interrogé qu'après, en vérification — jamais injecté dans le prompt initial. Objectif : que le modèle raisonne d'abord sur la frontière de confiance réelle de la cible, pas sur un pattern connu qu'il cherche à faire matcher.
- **Logging systématique** : pour chaque run, consigner la méthode utilisée (A/B/C), le modèle sollicité, l'entrée fournie, la sortie brute. Sert à détecter un biais récurrent du trio de modèles (ex. ignore systématiquement une couche réseau).

## 3. Combler les angles morts

- **Checklist de couverture** avant de conclure "rien trouvé" : vérifier que les 3 passes ont touché des zones de code réellement différentes, pas juste réordonné l'attention sur les mêmes 20%.
- **Scan indépendant** (SAST basique, grep sur patterns connus — eval, deserialize, exec…) en complément, jamais en remplacement du raisonnement des modèles. Sert de garde-fou contre un biais partagé par les trois passes.
- **Passe humaine ciblée** sur les 2-3 points jugés "sensibles mais clean" par l'IA — c'est souvent là que se cachent les faux négatifs (mauvais modèle mental du code, pas erreur de méthode).
- **Critère d'arrêt propre** : rien trouvé + couverture confirmée + scan indépendant clean → cible saine, documenter et passer à la suivante.

## 4. Empêcher la contamination des modèles

- RAG en lecture seule, post-passe A, jamais pré-chargé dans le system prompt du run.
- Raisonnement brut du modèle (sans RAG) et confirmation RAG a posteriori **comparés**, jamais fusionnés directement — si le modèle change d'avis seulement après avoir vu le RAG, c'est un signal à logger, pas à ignorer.
- Anonymiser/faire une rotation des noms de fonctions et variables entre sessions pour éviter qu'un petit modèle fine-tuné ne mémorise des motifs superficiels liés à une cible précédente plutôt que la logique réelle.
- Versionner les playbooks : toute modification suite à un faux positif/négatif doit être tracée et justifiée, pas patchée silencieusement — sinon dérive progressive non maîtrisée du comportement du trio.

## 5. Ce qui manquait

- **Budget token/temps par passe**, avec bascule automatique vers B ou C si dépassé sans critère de sortie atteint (évite la boucle infinie sur une passe A qui ne converge pas).
- **Registre des faux positifs/négatifs** passés, réinjecté progressivement dans le RAG pour l'affiner avec le temps (mais toujours en lecture post-passe A, jamais en amont).
- **Procédure de clôture "cible saine"** formalisée : ce qu'il faut écrire (méthodes utilisées, couverture, scan indépendant) pour ne jamais re-scanner une cible déjà traitée sans raison.
