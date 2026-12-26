# landing/

Static landing page for the apex domain https://bitwrap.io, linking BeatScript (beatscript.app), the dj.bitwrap.io sets, the windwheel tonewheel toy (windwheel.bitwrap.io), the djrust engine repo and the music ontology (beatscript.app/ontology).

`index.html` is self-contained: no scripts, no external fonts or assets, no trackers. Beside it: `llms.txt`, `robots.txt`, `sitemap.xml` and `favicon.svg`. It is not embedded in or served by the bitwrap Go binary.

Deploy: copy every file here except this README to `/var/www/bitwrap.io/` on pflow.dev; nginx serves that directory statically for bitwrap.io. Only link apps that return 200 on their own domain.
