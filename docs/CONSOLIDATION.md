# UCLI module consolidation
Founder decision 2026-12-06: Documentor and ADM are UCLI modules, not independent products. The sole future source repository is GoreeCloud/UCLI-tools. Existing executable names and package/signing identities are transitional compatibility contracts.

Imported complete main trees with original ancestry: ADM 06b29b39c944eb15ebdfe6cafc500058c7b979ba; Documentor ce2d16a2d1a858f5181e5d350b4a094af9bc4957. Active module CI uses the monorepo paths; ADM release regression currently exercises exact historical source. Monorepo source packaging and new provenance need separate qualification. Preserve open work, release assets and original refs before retiring old repositories. No stable release or production cutover implied.
