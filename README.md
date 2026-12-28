# OpenLinkplay Lab v0.3.2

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
De database wordt niet gewist; analyzer 3 voegt een pakketrapportkolom toe en
heranalyseert de oude images. Wacht tot de fase weer IDLE is. Vanaf 0.2.0 is de
compose ongewijzigd: bij gebruik van :latest volstaat Re-pull image and redeploy.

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
docker build -t openlinkplay-lab:0.3.2 .
```

Zet dan `LAB_IMAGE=openlinkplay-lab:0.3.2` in Portainer en deploy zonder Re-pull.

## Nieuw in 0.3.2 — Deep Firmware Analysis

Voor nieuwere uitgepakte pakketten (onder andere LPF2/UBI) onderzoekt de
worker ook reguliere bestanden buiten de bekende `bin` en `lib`-paden:
ELF-magic, SHA-256, architectuur, bitbreedte, endianness, .text-hash en
DT_NEEDED uit de ELF-programmaheaders. Vaste audio-/protocolmarkers zijn
aanwijzingen in statische bytes, geen bewijs dat een functie actief is.
Quasar-launchers, smplayer, libhrsc en andere gerichte componenten komen
ook in de bestaande gedetailleerde ELF-vergelijking. De inspectie heeft
limieten: 32 MiB per bestand, 512 MiB gelezen bytes per UBI-container,
64 gedetailleerde artefacten en 10.000 items. Niet-gelezen bestanden
worden gemarkeerd; legacy A31/SquashFS houdt de bestaande gerichte analyse.
De webinterface toont de inventaris en DTB-hardwaremetadata, en
`/export/deep-elf.csv` is geschikt voor exacte hashvergelijkingen (ook eerdere geselecteerde A31-artefacten, herkenbaar aan de kolom `coverage=selected`).
Opstart-/configuratiebestanden worden alleen gehasht en op vaste
vocabulaire onderzocht; geen raw inhoud, sleutels of configuratie-export.
DTB-herkenning, root-model/compatible en relevante audio-/geheugennodes
worden waar beschikbaar gerapporteerd; bekende kernelmagics zijn
herkenningssignalen, geen volledige kernelanalyse. Analyzer-revisie 5
start automatisch een heranalyse.

## Nieuw in 0.3.1 — LPF2-containers

Firmware met magic `LPF2` wordt herkend ongeacht de extensie. De parser
ondersteunt de uit aangeleverde A98- en A118-headers afgeleide v2-layout
(0x310-byte header, maximaal acht 0x60-byte partitierecords).
Hij controleert alle bereiken en overlap voordat er bytes worden uitgepakt,
vergelijkt de vermoedelijke SHA-1 met de exacte payload en bewaart ook SHA-256.
Een afwijkende checksum wordt gemeld; die partitie wordt niet verder uitgepakt.
Dit is geen controle van een digitale handtekening of bewijs van authenticiteit.
Geldige partities worden met de bestaande ZIP-, UBI/UBIFS- en ELF-analyse
onderzocht. De platformnaam uit de header wordt apart getoond; die is niet
noodzakelijk hetzelfde als de modelnaam in een catalogus.
De detailweergave en `/export/package-scans.json` tonen de partities, offsets,
formaten, checksums en eventuele overgebleven bytes. Niet-ondersteunde
partities worden zichtbaar als gedeeltelijke analyse. Het archief blijft
read-only. Na de upgrade voert de worker eenmaal een nieuwe analyse uit
(analyzer-revisie 4); opnieuw downloaden is niet nodig.

## Nieuw in 0.3.0 — A98 en Quasar

- De 19 publiek gecatalogiseerde Quasar-pakketten (1.853.804.096 bytes)
  hebben vaste bronlinks, verwachte grootte en SHA-256. Drie zijn expliciet
  Linkplay A98: Elari SmartBeat, IRBIS A en Prestigio Smartmate. JBL Link
  Music/Portable, andere Amlogic-modellen en Allwinner zijn vergelijkingsmateriaal,
  geen bewezen WiiM Home-compatibele firmware. Zie de [publieke catalogus](https://huggingface.co/datasets/vypivshiy/iot-quasar-dataset/blob/main/catalog.json).
- Metadata: 38 bijbehorende manifest/check_updates-bestanden en de originele
  catalogus. Deze worden alleen bewaard; er worden geen update-API's nagebootst.
- Hardware-archief: A98/A98M-datasheets, PCM5121-referentieschema, EVB quickstart,
  Audio Pro A48 interne foto's en twee modulefoto's. Ook de officiële A10/C10
  MKII WiiM Edition release notes als verwijzingen; hiervoor is geen publiek
  binair downloadadres vastgesteld.
- Bronstatus, groepsselectie (alle, Quasar, A98, documentatie) en kopieerbare
  downloadcommando's. De firmware, metadata en documenten worden in imports
  bewaard met SHA-256-receipts, zonder de bestaande mirror te wijzigen.
- Statische herkenning op magic bytes: ZIP, tar, xz, gzip, zstd, CPIO/newc en
  SWUpdate, UBI/UBIFS (ubi-reader), SquashFS/uImage en ELF. De bestaande
  ELF/sectie/functiehash-analyse wordt voor aangetroffen WMRM-componenten
  hergebruikt. Een pakketrapport toont de geneste paden, formaten, omvang,
  niet-onderzochte delen en analysefouten. Exporteer alle pakketrapporten
  via het dashboard of /export/package-scans.json.
- Geen flashen, geen uitvoering van binaries, geen mounten van vreemde
  bestandssystemen, geen sleutels of ontcijfering. Archive paths worden niet
  als hostpaden gebruikt; alleen geselecteerde reguliere bestanden worden
  gelezen. RAR, Android sparse/ext, onleesbare/versleutelde delen en
  onbekende formaten worden geregistreerd, niet automatisch gedecodeerd.

### Alle directe bestanden downloaden op Tower

Na publicatie van 0.3.2 en een Portainer-repull:

```bash
install -d -o 99 -g 100 -m 770 /mnt/blackpool/openlinkplay/imports
docker run --rm --user 99:100 --cap-drop ALL --security-opt no-new-privileges \
  --read-only --memory 256m --cpus 1 --pids-limit 64 \
  -v /mnt/blackpool/openlinkplay/imports:/imports \
  ghcr.io/sin7ek/openlinkplay-lab:0.3.2 python /app/ota.py download all
```

Dit probeert 81 vaste publieke bestanden: 19 Quasar-images, 39 JSON's,
7 hardware-documenten/afbeeldingen en 16 oudere firmware/MCU-kandidaten.
De downloader herkent bestaande bestanden met een overeenkomende catalogushash
of receipt, slaat ze over en probeert de rest. Fouten per bestand worden als
JSON gelogd, een mislukte batch heeft exitcode 1. De originele bestandsnaam
wordt bij Quasar voorafgegaan door het platform. Een digestmismatch stopt
de import. Het zijn onderzoeksbestanden, geen fabrikant-gevalideerde signaturen.

Vervang `all` in dit commando desgewenst door `quasar`, `a98`, `docs` of
een individuele source-ID. Voor de aparte gepubliceerde Hugging Face-mirror
gebruik je `download quasar --mirror` met dezelfde verwachte hashes;
redirects voor deze mirror zijn beperkt tot de HF-opslagdomeinen.
Andere redirects, 403/404 en ongeldige content worden als fout gemeld.
De oorspronkelijke URL en werkelijk gekozen download-URL staan in de receipt.
Nog niet live geverifieerd vanuit de ontwikkelomgeving.

### Zelf importeren

Plaats rechtmatig verkregen firmware in `/mnt/blackpool/openlinkplay/imports/`
(platte map, leesbaar door UID 99). De vijfminutenindex registreert de bestanden
en analyseert de nieuwe images automatisch. PDF's, foto's en *.meta.json
blijven documentatie (geen firmware-image). Bestanden met onbekende
extensie kunnen als .bin worden geïmporteerd. De worker heeft geen netwerk,
en de archiefmount is read-only. Downloads draaien apart, alleen met de
importmap als schrijfbare mount.

### Eerder bestaande functies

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
- De officiële Arylic downloadlijst publiceert MCU-bestanden, niet de netwerk-
  firmware. WiiM OTA API's zijn als bron geregistreerd, maar bieden voor zover
  vastgesteld geen openbaar firmwarecatalogus. Het Lab doet geen queryparameter-
  of identifier-enumeratie.

## Logs en beheer

```bash
docker logs -f openlinkplay-lab-worker
docker logs --tail 50 openlinkplay-lab-web
```

Productie-inventaris: wifi_audio_image, wifi_audio_image_v2,
wifi_audio_image_mcu en wifi_audio_image_dsp. Test/debug/crypt/whitelist en
niet-gemirrorde items zijn alleen metadata. Analyse ondersteunt
little-endian SquashFS 4 tot 128 MiB, pakketten tot 768 MiB; maximaal 2 GiB
getelde expansie, 10.000 entries, vijf nestingniveaus, 64 ELF-artifacts en
32 MiB per geselecteerd ELF-bestand. UBI/UBIFS heeft extra subprocesslimieten.
Een CPIO/UBIFS-inventaris is geen volledigheids- of integriteitsgarantie.
Geen decryptie of checks omzeilen. Genormaliseerde .rodata
negeert alleen uniek gevonden WMRM-builddatum en -tijd. Versie-extractie is
heuristisch. 'analyzed' betekent onderzocht, niet WMRM aangetroffen.

`python -m unittest discover -s tests -v` gebruikt synthetische fixtures,
mockdownloads, lokale ELF-bestanden, een genest xz/tar/CPIO-pakket en
synthetische ZIP. De CI test ook mkfs.ubifs/ubinize met ubi-reader.
De daadwerkelijke openbare downloads, hardware- en Unraid-deploymenttest
blijven aparte stappen.
