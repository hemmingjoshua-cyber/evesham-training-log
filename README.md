# Evesham Rowing Club training log

ThErgsday and weekend water availability, erg and cross-training log (with weight-adjusted scores),
PBs, club feed and stats, monthly erg programme with "today's workout", and a crew planner for coaches.

- `public/` – the website (index.html + club crest)
- `netlify/functions/api.mjs` – the server: usernames/passwords, roles (admin, coach, programme writer, rower), all data
- Data is stored privately in Netlify Blobs (EU, Frankfurt), only reachable through the server function.
- Programme uploads are read by Claude through Netlify's AI Gateway (uses Netlify credits).

First visit: the first person to open the site creates the admin account. After that only the admin adds people (Members tab).
