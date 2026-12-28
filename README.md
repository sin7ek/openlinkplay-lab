# OpenLinkplay Lab v0.2.0

Een lokale firmwarecatalogus en offline statische ELF/WMRM-analyser voor
Linkplay-apparaten. Geen firmware, privélogs, sleutels of apparaat-ID's in deze
repository. De analyseworker heeft geen netwerk, de archiefmount is read-only,
en geen firmware-executable wordt uitgevoerd of naar een apparaat gestuurd.

## Portainer op Unraid

De Docker-image wordt gebouwd en gepubliceerd door GitHub Actions naar
`ghcr.io/sin7ek/openlinkplay-lab`. Controleer eerst of de workflow geslaagd is
en het package openbaar is gemaakt of configureer je eigen GHCR-authenticatie
in Portainer. Met de bestaande archieflocaties:

```bash
install -d -o 99 -g 100 -m 770 \
  /mnt/user/appdata/openlinkplay-lab/database \
  /mnt/scratch/openlinkplay-lab/work \
  /mnt/blackpool/openlinkplay/imports
```

**Bestaande installatie:** stop de oude stack, back-up de volledige
databasemap (inclusief eventuele SQLite WAL-bestanden), bewerk de stack in
Portainer en vervang de volledige compose door [compose.yaml](compose.yaml).
Bij een succesvolle publicatie kun je hierna **Re-pull image and redeploy**
gebruiken. De DB, mirror en archive mounts blijven op dezelfde plek.
De database wordt niet gewist; de worker voegt de functiehash-kolom toe en
heranalyseert eerdere images (analyzer 2). Wacht tot de fase weer IDLE is.

**Nieuwe installatie:** Stacks → Add stack → Web editor → plak compose.yaml.
De bestaande S3-inventaris en mirror moeten onder `/mnt/blackpool/openlinkplay`
staan. Dashboard: `http://<Tower-IP>:8766`.

De webservice heeft geen login: houd de poort binnen je vertrouwde LAN, niet
publiek. `LAB_BIND_IP`, `LAB_PORT`, `LAB_WORKERS` en `LAB_IMAGE` zijn optionele
stackvariabelen. Standaard 4 workers, maximaal 8 CPU en 6 GiB RAM voor de worker.
Als GHCR niet beschikbaar is, kun je ook lokaal bouwen:

```bash
git clone https://github.com/sin7ek/openlinkplay-lab.git
cd openlinkplay-lab
docker build -t openlinkplay-lab:0.2.0 .
```

Zet dan `LAB_IMAGE=openlinkplay-lab:0.2.0` in Portainer en deploy zonder Re-pull.

## Functies in 0.2.0

- Firmwarecatalogus, SHA-256 deduplicatie en productreferenties (registraties
  zijn geen bewijs van model- of appcompatibiliteit).
- uImage-headers met CRC, gevalideerde SquashFS 4-superblocks en statische
  extractie van geselecteerde componenten via `unsquashfs -cat`.
- ELF-architectuur, sectiehashes, WMRM-banner, relevante dynamische symbolen,
  directe DT_NEEDED afhankelijkheden en groepering op .text-hash.
- Vergelijken: kies dezelfde component in twee images, zie sectie-, symbool- en
  exacte functiebytehashverschillen. Geen disassembly of relocatienormalisatie;
  gelijke bytes bewijzen geen gelijk runtimegedrag, gelijke grootte evenmin.
- Componenten: doorzoek de geïndexeerde componenten en directe afhankelijkheden.
- CSV-exports van firmware, WMRM en bronnen en volledige ELF-metadata als JSON.
- OTA & imports: een bronregister met gevonden publieke links en bekende API's.
  Kopieer het download- of testcommando naar Tower. De aparte eenmalige
  downloader gebruikt uitsluitend expliciet gepubliceerde, vaste HTTPS-bestandslinks,
  geen credentials of verzoeken naar apparaten. Er is geen netwerkendpunt voor
  downloads in de webserver. Geen redirect-following of automatisch raden van
  firmwareversies. HTTP-fouten worden als fout gemeld, zonder omwegen.

De officiële Arylic downloadlijst publiceert MCU-bestanden, niet de netwerk-
firmware. De Audio Pro release-CDN-link uit het EE-forum is een kandidaat; niet
bevestigd bereikbaar. WiiM OTA API's zijn als bron geregistreerd, maar bieden
voor zover vastgesteld geen openbaar firmwarecatalogus. Het Lab doet geen
queryparameter- of identifier-enumeratie.

### Zelf importeren

Plaats gedownloade en rechtmatig verkregen images in
`/mnt/blackpool/openlinkplay/imports/` (platte map, leesbaar door UID 99).
De vijfminutenindex registreert ze automatisch. De downloader maakt een
SHA-256-receipt in dezelfde map. MCU/opaque pakketten zonder SquashFS komen als
unsupported in de index; ZIP en RAR worden niet automatisch uitgepakt. Pak
zulke bestanden zelf in een aparte tijdelijke map uit en importeer het
juiste image afzonderlijk. Geen bootloader flashen met dit Lab.

Handmatig alleen de publieke URL's testen:

```bash
docker run --rm --user 99:100 --cap-drop ALL --security-opt no-new-privileges \
  --read-only ghcr.io/sin7ek/openlinkplay-lab:latest python /app/ota.py probe all
```

Een specifieke download (zelfde commando wordt in het dashboard gegenereerd):

```bash
docker run --rm --user 99:100 --cap-drop ALL --security-opt no-new-privileges \
  --read-only --memory 256m --cpus 1 --pids-limit 64 \
  -v /mnt/blackpool/openlinkplay/imports:/imports \
  ghcr.io/sin7ek/openlinkplay-lab:latest python /app/ota.py download up2stream_mini_v4
```

`list` geeft alle bron-ID's. `download all` downloadt de vaste publieke
bestandslinks, niet API's of catalogi. Een 403/404/redirect stopt die download.
Bestanden worden nooit overschreven. Geen toegang tot test/debug/whitelist.
Downloadresultaten zijn niet geverifieerd door de ontwikkelomgeving.

## Logs en beheer

```bash
docker logs -f openlinkplay-lab-worker
docker logs --tail 50 openlinkplay-lab-web
```

Productie-inventaris: wifi_audio_image, wifi_audio_image_v2,
wifi_audio_image_mcu en wifi_audio_image_dsp. Test/debug/crypt/whitelist en
niet-gemirrorde items zijn alleen metadata. Analyse ondersteunt
little-endian SquashFS 4 tot 128 MiB per bestand, maximaal 32 MiB per geselecteerd
rootfs-bestand. Geen decryptie of checks omzeilen. Genormaliseerde .rodata
negeert alleen uniek gevonden WMRM-builddatum en -tijd. Versie-extractie is
heuristisch. 'analyzed' betekent onderzocht, niet WMRM aangetroffen.

`python -m unittest discover -s tests -v` gebruikt synthetische fixtures,
mockdownloads en lokale ELF-bestanden. Image-build via GitHub Actions; de
hardware- en Unraid-deploymenttest blijft een aparte stap.
