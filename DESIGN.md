# AutoSecure design notes

## Direction

A self-hosted operations ledger for one administrator. Surfaces are flat and dark,
figures use tabular monospace, and headings are set in a heavy grotesk. The only
saturated color is the amber used for the primary action and active state. Green
is reserved for successful or secure states. Nothing glows, floats, or blurs.

## Tokens

- Background: `oklch(0.145 0.004 75)` (warm graphite)
- Surface: `oklch(0.185 0.005 75)`
- Text: `oklch(0.93 0.008 85)`
- Muted text: `oklch(0.68 0.01 80)`
- Border: `oklch(0.31 0.008 75)`
- Primary / signal: `oklch(0.78 0.15 68)` (amber), foreground `oklch(0.16 0.01 70)`
- Success: `oklch(0.73 0.12 155)`
- Destructive: `oklch(0.65 0.18 28)`
- Radius: 6px for controls and cards, 8px for modals. No pill cards.

No purple or indigo accents. No gradients, radial glows, glassmorphism, decorative
grids, or colored shadows.

## Type

- Display: Archivo 600/700/800, tight tracking, sentence case.
- UI: IBM Plex Sans 400/500/600.
- Data and labels: IBM Plex Mono 400/500/600, tabular numbers.
- Labels are short and literal. Page titles describe the screen, not a feeling.

## Voice

Name the mechanism and the next step. Use plain words, active voice, and sentence
case. Error messages say what failed and what to do next. Avoid "Welcome back",
"at a glance", "seamless", "unlock", and "effortless".
