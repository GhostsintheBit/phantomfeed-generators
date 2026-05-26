# Phantom Feed — Investigation Walkthroughs

**Private companion repo to [ghostsinthebit.github.io](https://ghostinthebit.com).**

This repo contains the full solution walkthroughs for each Phantom Feed
investigation scenario. They are kept separate from the public site on
purpose — the public site ships the data, the schema, the hints, and the
sample queries, but stops short of giving away the answer. Investigators
solve the case first; they consult these walkthroughs after.

## Contents

```
scenarios/
├── 01-logged-out-scrape/walkthrough.html        Beginner — logged-out scraping
├── 02-logged-in-mobile-scrape/walkthrough.html  Intermediate — authenticated API abuse
├── 03-insider-exfil/walkthrough.html            Intermediate — multi-table insider exfiltration
└── 04-living-investigation/walkthrough.html     Hard — 30-day cat-and-mouse capstone
```

Each walkthrough is a standalone HTML page that documents:

- The mental model needed to approach the scenario
- A staged solution: what query to run first, what it reveals, what to run next
- The defensible finding statement (who, what, how, impact)
- The strategic conclusions / lessons the scenario was designed to teach

## How to use this

Open any `walkthrough.html` directly in a browser. The pages reference
shared styling from the main public site at
`/platform/styles/core.css` — when viewing them standalone, expect them
to render as unstyled HTML. To view them styled, either:

1. **Serve them under the same domain as the main site** (e.g., proxy
   them at `/walkthroughs/...`).
2. **Serve them locally alongside the main repo:**
   ```bash
   cd /path/to/ghostsinthebit.github.io
   ln -s /path/to/this/repo/scenarios scenarios-walkthroughs
   python3 -m http.server 8000
   # then visit http://localhost:8000/scenarios-walkthroughs/<id>/walkthrough.html
   ```

## Distribution policy

These walkthroughs are kept entirely private:

- Not published on the live site
- Not linked from the public scenario manifests
- Not referenced anywhere in the public console UI
- Not indexed by search engines

The public console at [ghostinthebit.com](https://ghostinthebit.com) ships
the scenarios with instructions, hints, and sample queries, but never
mentions that walkthroughs exist. Share intentionally — for instance, to
interview candidates after they've attempted a scenario, or to colleagues
comparing solutions.

If you mirror this repo, keep it private.

## License

Copyright © Ghost in the Bit. All rights reserved.
