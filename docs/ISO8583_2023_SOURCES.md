# ISO 8583:2023 supplied-source register

Owner-supplied copies of public X9 maintenance-agency materials (https://x9.org/iso-8583-mas/). SHA-256 observed on the uploaded files, not publisher-signed verification. Original copyrighted files are not redistributed in this repository.

| Source | SHA-256 |
|---|---|
| Annex B representation abbreviations DOCX | 0ec174980396007653732f3919421fefb274131a6e910b795690b66f76496a31 |
| Annex C data element definitions 2025-05-06 PDF | 327b3174f2500d181f817d896ae9e4121c8499023531645a9f0d580fc3d8d982 |
| Annex D code listings 11-19 PDF | bced5964420cc1592b2621e530980a2d8d5bb8071e3df92271f198c65eb8d843 |
| Annex E message class definitions PDF | 6e4cf9fce90838f1dae938aa0295a9c8e2f365f295ff23b6acd09906c863dfde |
| Annex F message and transaction matching DOCX | 94a84eb717ac351006054619757bf120667b9c84bd47f4589f9a3e011d255d8b |
| Convergence workbook XLSX | d4e9b55d86538976a21b3c6237efeccf773e837418c4022c16cec728bc435ad7 |

## Implemented subset and explicit decisions
- Annex B table B.1: four-position variable length support; local frame cap remains 8192 bytes. Explicit MTI width and bitmap encoding; no autodetection or silent padding.
- Annex C table C.1 pp.1-4 and C.3.9 pp.88-89: DE4 constructed 16-digit amount, DE11 twelve-digit STAN, DE21 constructed 22 positions; only GHS 936 exponent 2, restricted uppercase alphanumeric trace, support indicator 1/2. DE39 four digits (table C.1 / D.3); no complete action-code validation. Structural subset fields 3,4,7,11,12,21,24,25,30,32,33,39,56,100. No PAN or sensitive fields.
- Annex E pp.1,24-27 tables E.16/E.17/E.18: three-position MTI; reversal advice 420/421, response 430, notification 440/450 conditional acknowledgement; only class 1/2 originals; amount reversed, partial requires original amount. Pure prechecks only: exact lifecycle, acquiring institution, processing code and bounded amount; no full conditional field validation or financial action.
- Annex F pp.1-2: distinguish STAN matching for an exchange from lifecycle matching across exchanges. Match only within authenticated participants, and use separate authorization grouping (support and trace) for split presentment; exact lifecycle helper conservatively includes token. No automatic aggregation, replay persistence or transaction matching authority in these pure helpers.
- Annex E specifies three MTI positions, but Convergence workbook MTI Messages sheet F3:F7 retains four-position values such as 2100. Follow Annex E for this explicit subset; don't infer network edition from MTI. Annex F examples use 18 positions, whereas Annex C.3.9 specifies 22 with four-digit authentication token. Reject shortened values, do not synthesize missing token. Annex C.3.24 DE56 defines original MTI as n4 despite Annex E three-position MTI. DE56 is bounded opaque numeric only here; do not interpret its original MTI or execute reversals until the exact mapping is agreed. Annex F split authorization matching and token usage require bilateral agreement.
- Legacy synthetic four-position router remains unchanged, not promoted to 2023 or certified. No 2023 ingress, response issuing, settlement, reversal ledger posting or MAC/HSM. All those require a complete message contract, code validation, original data matching and independent tests. Code Tables XLSX and applicable Ghana participant test pack are still outstanding.
