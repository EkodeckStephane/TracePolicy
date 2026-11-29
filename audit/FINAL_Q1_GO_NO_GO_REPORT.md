## Continuation update — 2026-11-29Q

The expanded publisher page and the authors' linked final-version `ddexplain` implementation sharpen the prior-art comparison for formal explanations of discrete-event executions. The implementation's inspected API organizes explanations around model transitions and choice levels; no explicit policy-rule deletion coordinate appears there. This does not establish that rule interventions cannot be encoded in the DES model or that its theory cannot subsume TracePolicy. Full definitions and proofs remain unavailable, so G1/G4 remain NOT VERIFIED and the overall decision remains **NO-GO**. The submitted article continues to cite only the peer-reviewed journal version. See `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md` and `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29Q.md`.

## Update: 2026-11-28F

Ten recent bibliography additions were checked against Semantic Scholar. Seven DOI records matched; three returned HTTP 429 after three attempts and were adjudicated using publisher/proceedings records. The audit found that Semantic Scholar can surface an earlier preprint year or misclassify a conference proceeding, so its metadata is treated as a locator and cross-check, not as the authoritative final citation record. Two bibliographic issues were corrected: Forgy's title wording and the published WIP suffix for Hasel Mehri et al.; registry DOI coverage now matches all 47 BibTeX DOI fields. The full SACMAT 2026 publisher-version paper establishes policy-feature causes with sufficiency and minimality, strengthening the prior-art collision. Publication-year/record discrepancies remain under source-level reconciliation; G13 and G1 remain NOT VERIFIED and the decision remains NO-GO. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28F.md`.

## Update: 2026-11-28E

A direct proof now maps every single-version event-rule core to a standard local AXp of the classifier induced by the retention evaluator. Cooper and Amgoud ECAI 2023 also examine constraint-aware AXp variants; under the manuscript definition every retention mask is admissible, so the standard AXp correspondence applies. This narrows the novelty claim: the explanation principle and minimality are inherited, and candidate contribution rests on the domain-specific evaluator semantics and independently evidenced utility. A peer-reviewed preprint-version source was not cited; the published ECAI proceedings record and full text were used. The submission bibliography has 67 entries (47 DOI fields), with no preprints. Semantic Scholar reconciliation for five recent additions remains open. The rebuilt manuscript and response pass audit/verify_final_package.py. Overall decision remains NO-GO; see audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28E.md.

# Rapport final d’audit scientifique Q1 — 28 novembre 2026

## Décision

**NO-GO pour une nouvelle soumission à Computers & Security dans l’état scientifique actuel.** Les sources et PDFs de soumission sont à présent synchronisés, et les nouveaux résultats ont été ajoutés au paquet auteur. Les preuves disponibles ne lèvent toujours pas le risque central de nouveauté et de portée scientifique soulevé par le rejet du 9 octobre 2026. Ce rapport évalue la maturité scientifique documentée; il ne prédit pas la décision éditoriale.

Le registre structuré des portes figure dans `audit/FINAL_SCIENTIFIC_GATE_STATUS.json`. Le statut `PASS` est limité aux exigences effectivement vérifiées dans leur périmètre. Les statuts `NOT VERIFIED` signalent l’absence de preuve suffisante pour le périmètre revendiqué.

## Éléments vérifiés dans cette continuation

- La soumission cite désormais des travaux évalués par les pairs sur les ancres temporelles de systèmes dynamiques et l’explication de violations dans les systèmes à événements discrets (pour Gössler et al., seul l’aperçu éditeur est accessible). Un preprint LTLf repéré pendant la veille est exclu du manuscrit, de la réponse, de la lettre et de la bibliographie de soumission; il reste uniquement dans l’audit interne comme piste non validée. La cartographie interne comprend 21 sources, dont 18 textes intégraux évalués par les pairs, deux notices/aperçus éditeur et cette piste non évaluée. Cette distinction ne résout pas le verrou d’originalité.
- La revue en texte intégral a été étendue à 18 sources primaires pertinentes. DEBAC (EuCNC/6G Summit 2025) traite les décisions d’accès adaptatives expliquées à partir d’un score comportemental; Maseno et al. (2026) proposent une évaluation quantitative de la fiabilité des explications d’IDS fondées sur l’apprentissage automatique. Les deux références sont intégrées au manuscrit et à la matrice comparative. Ce complément resserre les revendications admissibles, mais ne démontre pas l’originalité propre à TracePolicy.

- Le modèle sémantique indépendant avait contrôlé 94 160 paires politique/trace, 1 401 136 masques et 71 752 explications avec témoins, sans divergence dans son domaine généré. Ce contrôle est fini et borné; il ne prouve pas les propriétés pour toute politique ni pour tout état initial.
- L’ablation E-only/R-only/Union/E+R a été étendue à 239 alertes provenant de 120 strates non vides sur 30 workloads figés. Les 335 unions séparées étaient suffisantes dans le domaine conjoint; chaque cas possédait au moins une union égale à un noyau conjoint minimal. Les neuf fixtures contrôlées fournissent 11 unions suffisantes. Le contre-exemple sémantique construit montre toujours deux unions croisées insuffisantes sur quatre. Le corpus observé n’établit pas une défaillance fréquente; le contre-exemple ne mesure pas sa fréquence opérationnelle.
- Trois modifications de politique préspécifiées ont été rejouées sur toutes les fenêtres consécutives de cinq événements des 30 flux Docker figés, sans filtrage par étiquette d’attaque. Les décisions changent sur 604 fenêtres pour le seuil de brute force 4→3, 693 pour 4→5 et 179 après suppression de `D_ADMIN`. Les explications ordinaires de chaque version ont été vérifiées sur un cas représentatif par modification. Un nouveau pilote exhaustif définit une explication appariée des classes avant/après sur ces trois cas représentatifs; la suppression de `D_ADMIN` est alors expliquée par `{e:4, d:D_ADMIN.presence}`, même si le noyau ordinaire de la classe `Gap` est vide. Le pilote reste un AXp pair-valué exploratoire sur trois fenêtres, sans preuve de nouveauté ni d’utilité.
- Le manuscrit rapporte l’échantillon étendu et le replay. La réponse aux reviewers et la cover letter sont alignées. Le contrôle PDF relève zéro texte hors page, zéro citation/référence non résolue, 18 points de réponse et les longueurs finales 25/6/1 pages. La boîte verticale bibliographique de 20,998 pt reste signalée par LaTeX, sans rognage visuel observé.
- L’archive auteur mise à jour compte 1 991 membres; 1 986 empreintes sont vérifiées, avec trois références soumises vérifiées, zéro erreur CRC et zéro divergence de manifeste. Le snapshot scientifique testé est le commit `c6fb027fba1102768015a5dda1bf322bd6cefc34`; CI `46142868690` réussie.

Les fichiers `audit/COMPOSABILITY_ANALYSIS.md`, `audit/POLICY_VERSION_DIFFERENTIAL_ANALYSIS.md`, `audit/FORMAL_VERIFICATION_REPORT.md`, `audit/SOTA_SYSTEMATIC_REVIEW.md`, `audit/SCIENTIFIC_GAP_REGISTER.csv` et `audit/REVISION_ROADMAP.md` contiennent les détails et limites par sujet.

## Motifs du NO-GO

La vérification directe des textes intégraux précise le risque de nouveauté : le diagramme de changement de Margrave représente déjà les paires ordonnées de résultats de politiques et les régions de requêtes correspondantes; le pilote TracePolicy se ramène en outre à un AXp contraint sur une fonction à sortie paire. La différence candidate réside dans les interventions locales conjointes sur événements temporels et éditions explicites, sans résultat nouveau de classe de politiques ni avantage diagnostique mesuré à ce jour. Le rapport de correspondance et le protocole de comparaison figurent dans `audit/DIRECT_BASELINE_MAPPING_MARGRAVE_AXP_2026-11-28.md`.

1. **Nouveauté et importance.** La littérature établit déjà les explications de politiques, l’abduction conjointe de faits et règles pour d’autres objectifs, les AXp/CXp, le rejeu et le différentiel sémantique de politiques, ainsi que la comparaison d’explications entre modèles adaptés. Le pilote apparié de TracePolicy se ramène lui-même à un AXp sur une sortie paire; il distingue une intervention d’événements/édition, mais n’établit ni une propriété théorique nouvelle ni une utilité supérieure. La contribution centrale reste une instanciation possible, dont l’importance et la portée ne sont pas démontrées.
2. **Valeur empirique du joint.** Dans l’échantillon Docker étendu, la composition de noyaux séparés a préservé la décision pour toutes les unions observées. L’étude soutient l’exactitude du domaine conjoint et établit un contre-exemple de non-composabilité universelle, mais n’établit ni un gain empirique fréquent ni une amélioration d’utilité.
3. **Versionnement.** Le replay confirme que les trois mises à jour changent des décisions observées. Un pilote définit et vérifie une explication minimale de la paire ordonnée avant/après pour trois fenêtres sélectionnées; cet objet se ramène à un AXp pair-valué et reste sans comparaison directe à Margrave, sans holdout indépendant ni mesure d’utilité.
4. **Validation externe et reproductibilité.** Les expériences étendues utilisent le même corpus local figé et un échantillonnage conditionnel aux alertes pour l’ablation. Il manque une confirmation indépendante, non conditionnée aux alertes, sur des politiques opérationnelles réalistes. Le verrouillage transitif des dépendances et une reproduction complète depuis un clone propre ne sont pas achevés.
5. **Adéquation éditoriale.** Le moratoire public de la revue sur les soumissions où l’AI/ML constitue une composante significative pourrait concerner le cadrage XAI du manuscrit. L’application de cette politique à TracePolicy reste incertaine; le Guide for Authors détaillé n’a pas pu être consulté lors de l’audit.

## Portes de décision

| Porte | Statut | Conclusion vérifiable |
|---|---|---|
| G0 — critiques des reviewers | NOT VERIFIED | Les 18 réponses sont présentes et les documents sont cohérents; plusieurs objections scientifiques restent non résolues par des preuves. |
| G1 — originalité centrale | NOT VERIFIED | Le préprint LTLf 2026 couvre directement les AXp/CXp temporels sur traces (résultats non évalués par les pairs); Gössler et al. décrivent aussi les explications de violations sur exécutions de systèmes discrets, mais seul l’aperçu éditeur est accessible. Margrave et les AXp génériques restent des collisions. La valeur propre de l’intervention sur les règles n’est pas démontrée. |
| G2 — preuves et hypothèses | NOT VERIFIED | Des preuves et un vérificateur fini existent; l’audit indépendant exhaustif des théorèmes et des cas limites n’est pas terminé. |
| G3 — valeur de l’explication conjointe | NOT VERIFIED | Le corpus étendu ne montre pas d’échec de composition; le témoin construit ne donne pas une fréquence opérationnelle. |
| G4 — composabilité | NOT VERIFIED | Le critère exact se ramène à la présence d’un noyau conjoint minimal; aucune caractérisation structurelle utile de classe de politiques n’est établie. |
| G5 — comparaison équitable au SOTA | NOT VERIFIED | Vingt sources primaires sont cartographiées : dix-neuf textes intégraux, dont un préprint non évalué par les pairs, et un article vérifié uniquement à partir de l’aperçu éditeur. La comparaison native/adaptée/certifiée reste incomplète. |
| G6 — ablation essentielle | PASS | Les quatre configurations et familles de noyaux ont été évaluées dans le périmètre Docker/fixtures, avec vérification de toutes les unions échantillonnées et intégration au manuscrit. |
| G7 — passage à l’échelle | PASS | Le prototype borne l’énumération à 18 unités et rapporte une campagne contrôlée de 126 exécutions sur 5–18 unités; les revendications restent bornées à ce périmètre. |
| G8 — validation externe | NOT VERIFIED | Aucun jeu de confirmation indépendant adapté à l’estimand revendiqué n’est établi. |
| G9 — valeur du versionnement | NOT VERIFIED | Un pilote apparié vérifié sur trois fenêtres identifie les événements et l’édition nécessaires à la paire exacte de décisions; sa nouveauté, sa généralisation, ses comparateurs directs et son utilité restent ouverts. |
| G10 — pertinence opérationnelle/distribuée | NOT VERIFIED | Les preuves système sont bornées; perturbations distribuées complètes et bénéfice analyste mesuré manquent. |
| G11 — cohérence revendications/preuves | NOT VERIFIED | Les documents récents et résultats ajoutés sont alignés; la matrice complète C01–C13 et toutes les dépendances ne sont pas clôturées. |
| G12 — snapshot reproductible | NOT VERIFIED | Commit, CI et manifeste de paquet sont vérifiés; la reproduction complète depuis un clone propre avec environnement transitif verrouillé reste incomplète. |
| G13 — références vérifiées | NOT VERIFIED | La bibliographie de soumission compte 62 entrées, dont 42 avec DOI; l’audit compte une fiche par entrée. Cinq ajouts récents ont des contrôles éditeur/source primaire mais aucune réponse Semantic Scholar dans ce passage. La vérification exhaustive des métadonnées et la réconciliation complète demandée restent à achever. |
| G14 — limites et résultats défavorables | NOT VERIFIED | Le résultat de composabilité défavorable à un avantage pratique et les limites de versionnement sont rapportés; le registre complet des résultats négatifs reste à vérifier. |
| G15 — exigences de la revue | NOT VERIFIED | Le statut du moratoire AI/ML et les instructions éditoriales actuelles ne sont pas confirmés. |

Deux portes vérifiées sur leur périmètre limité ne compensent pas les portes scientifiques encore ouvertes. **La décision demeure NO-GO.**

## Travaux qui peuvent modifier la décision

1. Établir une contribution théorique ou empirique qui se distingue des AXp, du replay versionné et de l’analyse sémantique de changements de politiques, au-delà de l’objet défini.
2. Comparer le pilote apparié à Margrave et aux méthodes AXp génériques; caractériser ses garanties au-delà de la définition générique et évaluer des mises à jour réalistes sur des politiques indépendantes.
3. Exécuter un protocole gelé sur un holdout indépendant avec politiques réalistes et comparaison équitable; conserver les résultats défavorables.
4. Terminer l’audit des preuves, de C01–C13, des références, des dépendances transitives et de la reproduction en clone propre.
5. Confirmer auprès de la revue que le cadrage actuel relève bien de son périmètre éditorial avant dépôt.

## Mise à jour du contrôle éditorial et du paquet final

La page officielle Elsevier confirme le moratoire de la revue sur les soumissions où l'IA/ML constitue une composante significative. TracePolicy décrit un détecteur déterministe à règles explicites, mais la contribution centrale reste l'explicabilité en détection d'intrusion. Faute de précision publique sur ce cas limite, G15 demeure NOT VERIFIED; l'audit détaillé et la source sont dans `audit/JOURNAL_SCOPE_GATE_2026-11-27.md`. Le Guide for Authors ScienceDirect a renvoyé HTTP 403 et l'équipe éditoriale n'a pas été contactée.

## Résultat exploratoire ajouté après la décision

Un prototype réversible modélise explicitement les unités d’édition et conserve la paire exacte de classes alertes calculées avant/après neutralisation commune des événements. Les 64 affectations de chacun des trois cas ont été explorées; une procédure de vérification par réénumération a retrouvé les trois familles minimales et validé tous les témoins de suppression. La CI inclut ces commandes. Cette vérification partage encore l’évaluateur de référence et le constructeur de mises à jour; elle valide l’énumération finie et les certificats, pas une seconde sémantique.

Le pilote apporte un objet concret à comparer aux travaux antérieurs et explique l’édition `D_ADMIN` que le noyau `Gap` n’identifie pas. Comme l’objet est un AXp sur une fonction à sortie paire, ce résultat ne démontre pas encore une contribution originale distincte. Il n’est pas intégré au manuscrit ni à la réponse/cover letter. Les portes G1, G3, G5 et G9 restent NOT VERIFIED et le verdict ne change pas.

Le commit `f5f09345bcd66b90bc77af043c67d540543588d3` identifie le snapshot scientifique des campagnes expérimentales. Le commit `c6fb027fba1102768015a5dda1bf322bd6cefc34` intègre le rapprochement Margrave/AXp, et sa CI `46142868690` réussit les vérifications disponibles.

Après synchronisation des sources, PDFs et audits, le paquet auteur contient 1 991 membres, dont 1 986 empreintes couvertes par le manifeste; vérification : zéro erreur CRC et zéro divergence de manifeste. Le SHA-256 courant est enregistré dans `bundle_verification.json`.


## Continuation update — 28 November 2026G

The 15 Semantic Scholar publication-year discrepancies are now adjudicated against publisher/proceedings records; zero year discrepancies remain unadjudicated. This does not close G13, which remains NOT VERIFIED pending complete field-by-field verification of all 67 references. The updated author-review package passed manifest and CRC checks (2,035 archive entries; 2,029 manifest entries; zero disagreements). The decision remains NO-GO; see `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28G.md`.


## Continuation update — 28 November 2026H

Source-level verification now covers all 67 bibliography entries; the machine check confirms 67 citekey matches, 48 DOI matches, no unadjudicated year discrepancies, and no unreviewed preprints in the submission bibliography. G13 is PASS. The authors' 2026 workflow/rule/XAI architecture was newly surfaced and is explicitly distinguished in the manuscript and cover letter. The novelty gate remains unresolved, so the overall decision is NO-GO. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28H.md`.


## Superseding continuation ? 28 November 2026

The current structured gate file (`audit/FINAL_SCIENTIFIC_GATE_STATUS.json`) supersedes older counts in this report. The completed bibliography audit verifies 67/67 cited entries against documented sources, 48/48 DOI fields against the registry, and zero unadjudicated Semantic Scholar year discrepancies. No unreviewed preprint appears in the manuscript bibliography. One unreviewed temporal-trace preprint remains an internal search lead only; it is excluded from manuscript citations and is not treated as validated evidence. Elsevier's general guidance does not establish a universal prohibition, while the target journal's current specific instructions should govern; this project applies the more conservative exclusion.

The manuscript compiles to 28 pages; the response and cover letter compile to 6 and 1 pages. PDF verification found no out-of-page text or undefined references/citations. Overall decision remains **NO-GO**: novelty and several evidence, reviewer-resolution, reproducibility, and journal-scope gates remain unresolved.


## Exact remote snapshot check ? 28 November 2026

The designated GitHub branch is confirmed at `042883886709c2bee0d6d558a605ad3f88511e77`; Actions run `46152114901` succeeded on that SHA, and all workflow steps are green. In the archived Python 3.11.9 environment, all 68 unit tests pass. The 486-configuration LIME reproduction and saved deletion-witness checks also pass on that snapshot. These results reproduce the frozen fixtures and implementation; they do not provide independent external validation.

A hash comparison finds the author-review code and remote repository identical for all nine shared source-module files and 41 shared experiment scripts. Differences remain in a test file, three helper scripts, the formal specification, and historical/raw results and visualizations. Therefore the snapshot's full provenance and clean-clone reproducibility remain open (G11/G12 NOT VERIFIED). An earlier audit entry saying the unreviewed temporal-trace preprint was cited described an intermediate draft; the current manuscript and bibliography exclude it.


## Regression-coverage correction ? 28 November 2026

The remote revision branch now restores the temporal-position regression check and the four decision-level ALLOW/DENY assertions. The frozen publication manifest was updated to the new test-file hash after the first CI run exposed the stale entry. The corrected commit is `9bee35b4835b8a7079c934b802756ceb21447554`; local verification passes 69 tests and all 71 frozen-file checks. GitHub Actions run `46177171313` passed the complete workflow on that exact commit. Scientific novelty and external-validity gates remain open; this code-quality correction does not change the overall NO-GO decision.

## Sigma pinned replay — 28 November 2026

The revision snapshot at `05ccb4cf91ea8baeb43617a718a71653c2403b49` and CI run `46178672277` were the starting reference. Four Sigma pre-change positive regression samples were hash-checked and replayed with the pinned v0.8.5 EVTX checker under both their old and current rules. All eight runs returned one match with exit code zero. This confirms preservation of the attached positive examples; no old/new decision difference was observed, and the cases do not establish external generalization or differential explanation value. G8 and G9 remain NOT VERIFIED, G14 records the no-difference result, and the overall decision remains NO-GO. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28J.md` and `audit/SIGMA_PINNED_REPLAY_2026-11-28.json`.

## Continuation update — 28 November 2026N

GitHub Actions run `46187269734` passed on audit commit `8d8f0f29c30c33977a4d51e278f1ed054c747e08`. The published Gössler et al. (2026) article is now explicitly mapped as close prior art for causal explanations of discrete-event runs and safety violations. Only its publisher preview was accessible; full theorem-level comparison and the significance of TracePolicy's explicit policy-rule interventions remain open. No preprint was substituted. G1/G4 remain NOT VERIFIED, G15 remains open pending journal-scope clarification, and the overall decision remains NO-GO. The structured gate JSON serialization issue has been corrected and its G1 evidence updated. See `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md` and `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28N.md`.

## Continuation update — 29 November 2026R

The designated remote revision branch advanced to `f1df58b95ef017f647a9ded37ce2c5580fe46365`. GitHub Actions run `46244820124` completed successfully. The workflow passed the unit suite, independent semantic model checker, frozen-protocol and evidence verifiers, LIME sensitivity reproduction, joint/union ablations, restricted composability-family verification, paired policy-differential checks, generic AXp comparison, and distributed-campaign verifier. This verifies the committed code and frozen artifacts under CI; it does not close novelty, external-validity, operational-utility, or journal-eligibility gates. G1/G3/G4 remain NOT VERIFIED; G8/G9/G10/G15 remain NOT VERIFIED. The overall decision is NO-GO. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29R.md`.

## Full-text prior-art update — 29 November 2026S

The authors' 2019 DX'19 contribution has been located in full text and compared directly with TracePolicy. It already defines minimal event-subsequence explanations for modeled discrete-event safety violations and develops choice explanations over system branching. This further narrows the candidate novelty boundary: TracePolicy cannot claim minimal event-trace explanation in general. The DX'19 item is classified by institutional records as a workshop contribution, but an archival proceedings record and peer-review procedure were not verified; it remains an internal lead and is absent from the submitted bibliography. The peer-reviewed 2026 journal article remains the safe source for the shared research lineage and acknowledges a substantial extension of earlier work. G1/G5 remain NOT VERIFIED; overall status is NO-GO. See `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DX19_2019.md`.

## Publication-status adjudication — 29 November 2026T

An official Inria activity report classifies the Gössler et al. DX'19 item under “Conferences without Proceedings.” The authors' workshop manuscript therefore has no archival proceedings volume identified in the authoritative institutional list. Whether the workshop used peer review for presentation remains unverified. The submitted bibliography contains only the peer-reviewed 2026 journal article for this lineage, which itself discusses the earlier work. The 2019 text remains in the internal novelty audit and is excluded from submitted citations under the author's publication-quality constraint.

This resolves the source-handling question, not the novelty collision: the older text confirms that temporal event subsequences and choice-based explanation were already studied, while the 2026 journal article represents that line in a citeable peer-reviewed publication. G1/G5 remain NOT VERIFIED and the overall decision remains NO-GO.

- [Inria 2019 activity report](https://radar.inria.fr/report/2019/spades/bibliography.html)
- [Full internal prior-art mapping](DIRECT_BASELINE_MAPPING_GOSSLER_DX19_2019.md)
- [2026 peer-reviewed journal article](https://doi.org/10.1016/j.artint.2026.104588)

## SOTA source-coverage reconciliation — 29 November 2026U

The current comparison matrix parses as 21 source rows: 19 full texts reviewed, one peer-reviewed journal article assessed through publisher preview, and one DX'19 workshop lead listed institutionally as a conference without proceedings. A separate unreviewed preprint is retained only as an internal search lead. The previously reported aggregate of 21 sources did not reconcile to the current registers and is withdrawn. The row-level matrix and a new reconciliation report now define the coverage count. This bookkeeping correction does not establish literature completeness or originality; G1/G5 remain NOT VERIFIED and overall status remains NO-GO.

A published OASIcs 2024 DES-diagnosis paper was also mapped as adjacent work. It computes subset-minimal model-based fault diagnoses incrementally, but its output and semantics differ from TracePolicy's decision-preserving event/rule intervention cores. It is relevant to claims about minimality and temporal diagnosis, not a direct IDS explanation baseline. See `audit/DIRECT_BASELINE_MAPPING_LAMPERTI_ZANELLA_DX2024.md`.

## Venue-policy recheck — 29 November 2026V

The official Elsevier page still states that the journal has a moratorium on submissions featuring AI/ML as significant components and excludes applying AI/ML techniques to system security and privacy. TracePolicy's decision oracle is a deterministic policy engine; its KernelSHAP/LIME comparisons are substantively framed and evaluated. The publisher wording does not resolve whether those baselines make AI/ML significant in this manuscript. The previous submission passed an aims-and-scope screen but was not explicitly assessed against the moratorium. No editorial inquiry has been sent. G15 remains NOT VERIFIED; the target-venue route is unresolved.

Source: [Elsevier journal page](https://shop.elsevier.com/journals/computers-and-security/0167-4048).

## LID-DS scenario portability implementation — 29 November 2026W

The staged LID-DS evaluator now follows the scenario declared in its integrity manifest through all four stages, and the outer ZIP auditor infers or validates the scenario root. Two synthetic tests, the full local test suite, the 74-file frozen-publication verifier, and the revision-evidence verifier pass. This establishes the code path on fixtures only: no additional LID-DS scenario archive was available or evaluated. The prior CI run predates this patch, so a new remote run is required before the code change is considered snapshot-verified. G8 remains NOT VERIFIED; G11/G12 remain open pending commit and CI. Overall decision remains **NO-GO**. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29W.md`.

## Remote verification update — 29 November 2026X

The code and test changes are now committed at `d72e3ce6737f81ad972d5b8bbc33f2a29fca5b07`; GitHub Actions run `46250928985` passed the full workflow. This closes the CI check for this snapshot only. No new LID-DS scenario archive was evaluated, so G8 remains NOT VERIFIED; the overall decision remains **NO-GO**. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29X.md`.

## Output-path safety correction — 29 November 2026Y

The multi-scenario CLI now requires an explicit output directory for any non-default scenario, preventing accidental overwrite of the historical CVE-2020-23839 result directory. The default scenario retains its established output. Three targeted synthetic tests, the full local suite, and all 74 frozen-publication hash checks pass. CI for this final safety correction is pending; no additional LID-DS archive has been evaluated. G8 remains NOT VERIFIED and the overall decision remains **NO-GO**. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29Y.md`.

## Output-path safeguard CI result — 29 November 2026Z

The correction is committed at `581a0e11d1da12939debfef8cab8cbb8f93adc43`; CI run `46251864090` passed the complete workflow. The implementation is now snapshot-verified. Its evidence remains fixture-based until a second LID-DS scenario archive is evaluated. G8 remains NOT VERIFIED and the overall decision remains **NO-GO**. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29Z.md`.


## Update: 2026-11-29AA–AB — LID-DS acquisition status

A size discrepancy was found between the prior screen of two individual LID-DS 2021 Proton-share objects and a third-party scenario page that does not identify its dataset edition. The official 2021 archive identity therefore remains subject to byte-level confirmation. The official Proton Drive SDK was installed only in a temporary directory; its Node 25/tsx probe failed before authentication because the crypto dependency exposes `openpgp/lightweight` only for browser builds. No archive was acquired or evaluated. G8 remains **NOT VERIFIED** and the overall decision remains **NO-GO**. See `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29AA.md` and `audit/FINAL_CONTINUATION_ADDENDUM_2026-11-29AB.md`.


## Formal composability gate update

An exact pair-composition proposition has now been proved for the finite Cartesian intervention domains used by the evaluator: the union of an inclusion-minimal event-only core and an inclusion-minimal rule-only core is jointly sufficient exactly when it is itself a joint inclusion-minimal core. The proof needs a common factual context, disjoint event/rule coordinates, and exact universal sufficiency; it does not assume monotonicity of the target classifier. Exhaustive validation covered all 32,768 four-coordinate Boolean functions with a positive factual assignment, and both the theorem check and the engine-level crossed-pair witness tests pass. This closes G4 for the declared semantics. The proposition is generic AXp-level structure and is not claimed as novel; G1 and G3 remain open. Overall decision stays **NO-GO**.
