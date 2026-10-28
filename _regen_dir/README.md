# Slides — the kChat chain

Six slides per deck, 1920x1080, built with PIL. **The PNGs are the deliverable; the two builders are the source.**

```bash
python kataha/knowledge/slides/build_en.py     # -> this folder
python kataha/knowledge/slides/build_ja.py     # -> ja/
```

| file | what it says |
|---|---|
| `01-title` | 9.6 (`S:C`) with 8.8 (`S:U`) beside it, and what the chain reaches |
| `02-defects` | the three defects, each with its file:line and a `measured`/`source` chip |
| `03-chain` | the seven links, colour-coded, **with the unmeasured entry route given its own card** |
| `04-sink` | runs A/B/C/D — the chain, a negative control, and two that remove only the execution |
| `05-honesty` | what is measured, what is not, and why the gap is stated rather than hidden |
| `06-remediation` | three fixes, **one verified, two recommendations** |

## Two rules in `slidekit.py`, both learned by shipping the bug

**1. Never choose a font by inspecting a string's content.** The first Japanese deck drew
`"will-navigate は解析不能URLと"` in Consolas because the string contained `will-`, and every Japanese
glyph came out as a hollow box. `mixed()` splits a string into runs and gives each run a font that owns
its glyphs.

**2. Place text by baseline, not by a fixed step.** Consolas 17 has ascent 13 and Yu Gothic 19 has ascent
17, so a fixed `+32` step made Japanese lines sag 4px and the gaps wobble 36/32/28.

## Why not an image model

A chain diagram is made of `externalAPI.ts:253-255` and `9.6` versus `8.8`. A diffusion model garbles
exactly that. **Deterministic rendering keeps the code legible and makes a correction a one-coordinate edit.**
