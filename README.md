# OpenLinkplay Lab v0.3.8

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
De database wordt niet gewist. De upgrade van 0.3.2 naar 0.3.3 wijzigt de
firmware-analyserversie niet en vereist geen nieuwe analyse. Vanaf 0.3.3 is de compose uitgebreid met de monitor. Vervang de stack éénmalig
door de nieuwe compose; daarna volstaat Re-pull image and redeploy bij :latest.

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
docker build -t openlinkplay-lab:0.3.8 .
```

Zet dan `LAB_IMAGE=openlinkplay-lab:0.3.8` in Portainer en deploy zonder Re-pull.

## Nieuw in 0.3.8 — eventgestuurde OTA-polling

Na Re-pull en redeploy is de snelle polling standaard actief; geen nieuwe
compose of watchdog nodig. De live observer schrijft onmiddellijk een signaal
naar de lokale monitor-DB zodra een verse uitgaande TCP-verbinding met een
herkende vendor-OTA-host via HTTP Host/TLS SNI is vastgesteld. DNS alleen,
offline PCAP-import, oude pakketten en algemene CDN-hosts starten geen poll.

De monitor leest het betreffende lokale apparaat zo snel mogelijk uit, daarna
ongeveer elke vijf seconden gedurende maximaal twee minuten (maximaal 24
starts per venster; geen overlap per IP; vier gelijktijdige apparaten maximaal).
Een normale scan kan één slot vrijlaten voor de snelle poll. Timeouts of een
lopende poll kunnen de timing vertragen. Per IP geldt een cooldown van drie
minuten vanaf het begin van het venster, zodat retries het niet verlengen.
De bestaande vijfminutenpolling en handmatige Burst blijven actief.

Snelle reads gebruiken enkel de eerder bekende API-route of vaste lokale
default. Voor Audio Pro blijft dit de ondersteunde read-only pywiim
getStatusEx; uitgebreide OTA-velden zijn daar mogelijk niet toegankelijk.
Geen nieuwe commando's, geen update-trigger, geen externe API-aanroepen,
geen onderschepping van TLS. De statusmomenten (ook zonder versiewijziging)
en gefilterde image-namen/versies worden lokaal gelogd. Publieke, exacte
firmware-URL's blijven in de bestaande URL-kandidatenlijst; querystrings,
tokens of overige responsevelden worden niet opgeslagen. Geschiedenis is
begrensd tot 500 afgesloten vensters en 5000 metingen (maximaal 90 dagen
voor vensters). Dashboard/JSON tonen de 100/200 recentste vensters/metingen.

Uitschakelen (of weer inschakelen) op Tower:

```bash
docker exec openlinkplay-lab-monitor python /app/ota_monitor.py reactive-disable
docker exec openlinkplay-lab-monitor python /app/ota_monitor.py reactive-enable
```

Dit is onafhankelijk van de optionele raw PCAP-capture. De instelling blijft
behouden na een herstart. Bij een uitschakelactie kan een al gestarte read
nog worden afgerond.

## Nieuw in 0.3.7 — automatische OTA-capture

Een opt-in, continue selectieve capture via de bestaande OpenWrt-watchdog.
Geen composewijzigingen. Op Tower, na Re-pull en redeploy:

```bash
docker exec openlinkplay-lab-monitor python /app/ota_auto.py enable
docker exec openlinkplay-lab-monitor python /app/ota_auto.py status
```

Wacht op de actieve observer. Er is geen handmatige updatecheck nodig en
de monitor verandert niets aan de apparaten. Instelling blijft behouden bij
herstart. Voor de acht vaste IP's wordt een begrensde TCP-beginbuffer in RAM
bijgehouden (max. 128 verbindingen van 64 KiB, 20 s). Alleen een waargenomen
OTA-host via TLS SNI, een S3/CloudFront-host binnen 5 minuten na OTA-contact
van hetzelfde apparaat, of een expliciete credentialvrije plaintext HTTP
package-GET komt in aanmerking. Na respectievelijk 5 MiB, 10 MiB of
256 KiB inkomende IP-bytes wordt de tijdelijke PCAP definitief bewaard.
Kleine checks verdwijnen als PCAP; samengevatte verbindingmetadata blijft
(laatste 2000, dashboard toont 200). Dubbele TCP-pakketten/headers kunnen
meetellen; het is geen exacte bestandsgrootte of bevestiging van firmware.
Gewone HTTP-verzoeken worden niet als raw bewaard; TLS is niet gedecodeerd.

Per kandidaat: maximaal 512 MiB / 1 miljoen pakketten / 30 minuten, na
90 s stilte afgesloten. Maximaal acht actieve en 256 bestanden, totaal
2 GiB (los van handmatige capture), geen automatische verwijdering van
behouden kandidaten. Onbevestigde .part-bestanden worden bij afsluiten of
observerherstart verwijderd. Na een onderbreking blijft een gepromoveerd
bestand beschikbaar, mogelijk onvolledig. Bij I/O-fouten stopt de automatische
capture; metadata-monitoring blijft zo mogelijk lopen. Herstart observer
en schakel opnieuw in na oplossen. Beperkte snaplen, router-offload,
ongelabelde of al lopende sessies, QUIC/IPv6 en missende pakketten kunnen
een opname incompleet maken. Automatische capture start standaard uit.

Bestanden staan lokaal en privé (0600, directory 0700) in
`/mnt/user/appdata/openlinkplay-lab/database/ota-auto/`. Niet delen of
meenemen in appdata-back-ups als gevoelige netwerkgegevens niet gewenst zijn.
Geen raw PCAP in dashboard of JSON-export. Handmatig verwijderen van een
afgeronde opname: `docker exec openlinkplay-lab-monitor python /app/ota_auto.py purge <id>`.
Uitschakelen (geen verwijdering van bewaarde kandidaten):
`docker exec openlinkplay-lab-monitor python /app/ota_auto.py disable`.

## Nieuw in 0.3.6 — OTA Burst Capture en URL-kandidaten

Bestaande 0.3.5-stack: **Re-pull image and redeploy** bij `:latest`, geen
compose- of watchdogwijziging. De monitor-DB krijgt alleen extra tabellen;
de offline firmware-analyser blijft op versie 5. De monitor bewaart standaard
metadata, geen raw PCAP. Nieuw is een expliciet ingeschakeld opnamevenster.

### Voor een firmware-update van een eigen apparaat

1. Stop muziekweergave op het te onderzoeken apparaat. Controleer de bestaande
   watchdog en de groene capture-status in het tabblad OTA-monitor.
2. Kies één IP en een duur van maximaal 30 minuten. Op Tower:

```bash
docker exec openlinkplay-lab-monitor python /app/ota_monitor.py capture-check &&
docker exec openlinkplay-lab-monitor python /app/ota_capture.py arm 192.168.1.131 --minutes 30
```

3. Wacht tot **Opname gereed** in OTA-monitor verschijnt (normaal binnen
   15 seconden na arm zolang de observer leeft). Controleer de router-snaplen
   en afgekapte pakketten. Start pas dan de officiële update via WiiM Home.
   Het geselecteerde apparaat krijgt daarnaast ongeveer elke 20 seconden
   dezelfde read-only API-controle; reguliere polling van alle acht blijft
   actief. De monitor start zelf nooit een update.
4. Wanneer de update klaar is, stop de opname. Ook zonder stop stopt de
   opslag uiterlijk bij het aflopen van de tijd, 256 MiB of 1 miljoen
   pakketten. De totale gereserveerde PCAP-opslag is 1 GiB.

```bash
docker exec openlinkplay-lab-monitor python /app/ota_capture.py stop
docker exec openlinkplay-lab-monitor python /app/ota_capture.py status
```

Het venster slaat uitsluitend pakketten van de geselecteerde IP op,
**vanaf** herkenning van een expliciete HTTP Host of TLS SNI op een
OTA-/release-host, S3-opslaghost of CloudFront-CDN. Het benoemt mogelijke
CDN-transfers apart: dat kunnen ook gewone streams zijn. Niet-herkende,
eerder verstuurde, afgekapte of door router-offload gemiste pakketten kunnen
ontbreken. De beperkte TCP-prefixparser kan in-order gesplitste HTTP-headers
en TLS ClientHello's samenvoegen, maar doet geen volledige TCP-reassembly,
TLS-decryptie, ECH/QUIC/IPv6-analyse of payloadreconstructie. De bestaande
routercapture bepaalt de werkelijk geleverde snaplen. De teller 'afgekapt'
maakt oorspronkelijke versus opgenomen pakketlengte zichtbaar; het PCAP
behoudt microseconde-timestamps en wire lengths (nanoseconde-input wordt
naar microseconden afgerond).

PCAP wordt lokaal opgeslagen in
`/mnt/user/appdata/openlinkplay-lab/database/ota-captures/<id>.pcap`
(mode 0600, directory 0700, container user 99). **Behandel deze bestanden
als privé**: ze kunnen onversleutelde headers of andere lokale informatie
bevatten en de appdata-back-up kan ze meenemen. Ze worden niet aangeboden in
de webinterface of JSON-export. Bestanden worden niet automatisch verwijderd.
Na stop/expiry en bevestiging door de observer (maximaal ongeveer 15 seconden later) kan een afgeronde opname
expliciet worden verwijderd met
`docker exec openlinkplay-lab-monitor python /app/ota_capture.py purge <id>`.
Bewaar eerst een lokale kopie als je die nog nodig hebt.

### Downloadbare leads en systeemlogs

URL-kandidaten komen uit herkenbare plaintext HTTP GET-headers, expliciete
URL-velden in bestaande read-only OTA-info of uit lokaal gedecodeerde logs.
Alleen file-achtige URL's op herkende OTA/CDN-hosts, zonder query, fragment,
credentials of herkenbare geheime padsegmenten, worden geregistreerd. Geen
bewijs dat een kandidaat publiek is, of dat de betreffende response firmware
is. Lever een eigen gedecodeerde log (maximaal 16 MiB) via stdin aan:

```bash
docker exec -i openlinkplay-lab-monitor python /app/ota_capture.py scan-log 192.168.1.131 < /pad/naar/syslog-decoded.txt
```

Het logbestand wordt niet bewaard; alleen geaccepteerde URL's blijven in de
DB. We slaan geen complete logregels op. Inspecteer de kandidaten voor je
een export met iemand deelt. Ook signed URL's met querystrings worden
bewust niet gereplayed. Gebruik **Kopieer download** bij een gecontroleerde
kandidaat. Dat start niets vanuit de webinterface, maar geeft een apart
Docker-commando met read-only DB, writable imports, een harde limiet van
768 MiB per bestand, TLS-verificatie en DNS naar een vastgepind publiek IP.
Geen redirects, retries bij een fout of toegangstokens. HTTP vereist
expliciet `--allow-http` omdat het niet is geauthenticeerd. Een geslaagde
download met herkenbare package-signature wordt atomair in imports gezet
met SHA-256 en herkomstreceipt; de worker analyseert die in de volgende
indexronde. Dit is geen fabrikant-signatuurverificatie en de worker flasht
niets. Er is geen garantie dat een moderne OTA via HTTPS een bruikbare
bestands-URL prijsgeeft.

De OTA-tijdlijn toont ook eerste herkende OTA/CDN-verbindingen, een
10 MiB-drempel per verbinding, firmware/statuswijzigingen en bestaande
uuraggregaten. Records geven observatietijden, geen exacte installatietijden.
De vaste source-probe bevat ook de publiek genoemde Rakoit
`third/Fosi_Audio_T10/product.xml`-manifest-URL (beschikbaarheid onbekend).

## Nieuw in 0.3.5 — Audio Pro MkII via pywiim

Bestaande installaties: **Re-pull image and redeploy** bij `:latest`, zonder
compose-, database- of watchdogwijziging. De Docker-image installeert pywiim
op een vaste versie uit `requirements.txt`; de monitor toont de werkelijk
geïnstalleerde versie. Bij een TLS-fout op de bekende MkII-poort 4443 van
192.168.1.135/.136 gebruikt de monitor de upstream pywiim-client om uitsluitend
`getStatusEx` te lezen. Scope en methode worden gecontroleerd, redirects
geweigerd; er worden geen certificaten, tokens, UUID's, MAC-adressen of ruwe
responses geëxporteerd. De standaard native status- en OTA-polling blijft
ongewijzigd voor de overige apparaten. Alleen daadwerkelijk gerapporteerde
firmware-, project-, WMRM- en andere allowlisted velden worden opgeslagen.
Op deze fallback worden geen aanvullende OTA-commando's uitgeprobeerd.

Bij een mislukte beveiligde verbinding blijft de laatste firmware-inventaris
behouden, met actuele diagnose en status. Werking op de twee fysieke speakers
moet na deployment worden bevestigd.

### pywiim onderhouden

[Dependabot](https://github.com/sin7ek/openlinkplay-lab/pulls) controleert
wekelijks op pywiim-updates en opent een PR voor de pin in
`requirements.txt`. Pull requests draaien de tests inclusief de adapter,
maar publiceren geen Docker-image. Bekijk de wijziging en de groene tests
voordat je merget. Na merge bouwt en publiceert de bestaande workflow een
nieuwe image. Gebruik dan Portainer Re-pull and redeploy. Geen pip-upgrade in
een draaiende container; die is niet persistent en omzeilt de testworkflow.
De versie in de dashboard-header kan gelijk blijven bij alleen een
dependency-update; de pywiim-versie in het OTA-tabblad toont de wijziging.

Controle op Tower:

```bash
docker exec openlinkplay-lab-monitor python -c 'from importlib.metadata import version; print(version("pywiim"))'
```

De losse NUC-testinstallatie `~/pywiim-test` staat los van de container.
Upgrade deze bewust wanneer je wilt testen:

```bash
~/pywiim-test/bin/python -m pip install --upgrade pywiim
```

Voor de bestaande source-checkout onder `~/openwiim-lab/evidence/pywiim`:
behoud lokale onderzoekswijzigingen, controleer eerst `git status --short`,
en update alleen een schone checkout:

```bash
cd ~/openwiim-lab/evidence/pywiim
git status --short
git pull --ff-only
.venv/bin/python -m pip install -e .
```

## Nieuw in 0.3.4 — capture-watchdog, serververkeer en Audio Pro-diagnose

Bestaande 0.3.3-stack: **Re-pull image and redeploy** volstaat bij `:latest`.
Geen compose-wijziging of nieuwe firmware-analyse nodig; nieuwe tabellen
worden additief aangemaakt in de bestaande monitor-DB.

Na de update: stop het oude capture-script in Unraid User Scripts en haal de
nieuwe watchdog uit de container:

```bash
docker cp openlinkplay-lab-monitor:/app/ota-capture-watchdog.sh /mnt/blackpool/openlinkplay-ssh/ota-capture-watchdog.sh
chmod 700 /mnt/blackpool/openlinkplay-ssh/ota-capture-watchdog.sh
```

Vervang de inhoud van je bestaande User Scripts-script door:

```bash
#!/bin/bash
exec bash /mnt/blackpool/openlinkplay-ssh/ota-capture-watchdog.sh
```

Start in de achtergrond (At Startup of Array Start, nadat Docker beschikbaar
is). Gebruik de bestaande beperkte SSH-sleutel en vastgelegde router-hostkey
onder `/mnt/blackpool/openlinkplay-ssh/`; de vaste router is standaard
192.168.1.1 en het bestaande geforceerde SSH-commando is `capture`. Afwijkende
configuratie kan via de variabelen bovenaan het script worden ingesteld.
Er is geen nieuwe routerconfiguratie of Docker-socketmount nodig. Stop een
eventuele oudere instantie eerst; de watchdog gebruikt dezelfde locklocatie
`/var/lock/openlinkplay-ota-monitor.lock`.

De watchdog bewaakt beide child-processen én de container-ID/starttijd, en
controleert een observer-heartbeat die elke 15 seconden ook zonder pakketten
wordt bijgewerkt. Een stille verbinding is dus geen fout. Bij ontbrekende
heartbeat na de opstartgrace, herstart of verbroken pipe worden beide
processen gestopt en opnieuw gestart. Standaard wordt bovendien elke zes uur
een nieuwe capture geopend. Zonder ingeschakeld opnamevenster bewaart de monitor metadata:

- Status: actief, stil, gestopt, verouderd, of niet gestart. Offline PCAP-import
  werkt nog via `observe` zonder `--live` en verandert de live-heartbeat niet.
- IP-bytes per uur per herkende server, uitsluitend aan verbindingen met
  waargenomen HTTP Host of TLS SNI toegerekend. Niet alle bytes zijn
  toerekenbaar; IP-overhead en eventuele retransmissies tellen mee.
- Mogelijke OTA-transfer: ten minste 10 MiB inkomend per uur op een OTA-host;
  geen bevestiging van een firmwaredownload of bestandsnaam.
- Automatisch geregistreerde OTA-hosts uit bestaande en nieuwe waarnemingen,
  inclusief apparaat-IP's en bewijssoort. Onbekende leads worden niet
  automatisch online bevraagd. De vaste bronnenlijst bevat nu ook
  `wiimhome-ota-gva.linkplay.com`, waargenomen op Ultra en Pro.
- Audio Pro/API-diagnose: de bestaande poorten plus HTTPS 8443 en HTTP 8080
  als expliciete, experimentele getStatusEx-fallbacks op de acht vaste IP's.
  Per poging wordt een beknopt resultaat opgeslagen; geen authenticatie,
  certificaatomzeiling op externe servers, of garantie van ondersteuning.

Controleer op Tower: `docker top openlinkplay-lab-monitor` (monitor en
observe), `docker exec openlinkplay-lab-monitor python /app/ota_monitor.py capture-check`
(exit 0 voor levende observer), en het tabblad OTA-monitor. De netwerkcapture
blijft beperkt tot de bestaande routerfilter en de parserbeperkingen hieronder.

## OTA-monitor & archiefbronnen (sinds 0.3.3)

De nieuwe derde service `openlinkplay-lab-monitor` pollt standaard elke vijf
minuten uitsluitend de acht lokale adressen 192.168.1.130 t/m 192.168.1.137.
Alleen `getStatusEx`, `getMvRemoteUpdateDeviceOtaInfo`,
`getMvRemoteUpdateStatus` en `GetUpdateServer` worden gelezen; geen
updatecheck-trigger, instellingen, UART-commando's of firmware-installatie.
De lokale HTTPS-poorten 443/4443/8443 en HTTP 80/8080 worden geprobeerd,
zonder redirects of tokens. Zelfondertekende certificaten op deze vaste
lokale IP's zijn toegestaan. Audio Pro met verplichte clientcertificaten
kan nog onbereikbaar zijn. Het overzicht behoudt laatst waargenomen metadata
en geeft de bereikbaarheid en tijd van de laatste poll expliciet aan.

Het project wordt rechtstreeks uit de API opgehaald, inclusief `priv_prj`,
`project_build_name` en `branch` indien gerapporteerd. De getoonde
`WiiM_Ultra` uit Arylic Update Tool 1.1.8 is een project-ID, geen bewijs
dat die tool op een Ultra firmware kan installeren. Voor WiiM Mini is
`Muzo_Mini` een eerder waargenomen project-ID; voor Arylic S50A
`ARYLIC_S50A`. MCU/DSP-versies en `uart_pass_port` zijn eveneens zichtbaar.

De monitor gebruikt een aparte SQLite-database `ota-monitor.sqlite`
in dezelfde persistente databasemap. De analyserversie blijft 5:
geen heranalyse nodig voor deze release. De webservice leest alleen
de monitorgegevens, ook via `/api/ota-monitor` en
`/export/ota-monitor.json`. Houd de webinterface op een vertrouwd LAN.

### OpenWrt-capture (optioneel; noodzakelijk voor netwerkobservaties)

Een Docker bridge op Tower ziet het internetverkeer van andere apparaten
niet zomaar. Gebruik de router die het verkeer werkelijk doorstuurt. De
watchdog hierboven gebruikt de bestaande beperkte OpenWrt-capture met
tcpdump op br-lan, voor de acht vaste IP's en poorten 53, 80, 443, 4443 en
8020. Controleer het routerfilter en de SSH-hostkey indien je een nieuwe
installatie inricht. Een eenmalige, reeds geautoriseerde Ethernet-PCAP
kan ook zonder watchdog worden ingelezen:

```bash
docker exec -i openlinkplay-lab-monitor python /app/ota_monitor.py observe < capture.pcap
```

Metadata: UDP-DNS-vragen, complete (niet gefragmenteerde) TCP TLS
ClientHello-SNI, duidelijke HTTP Host-header, geselecteerde poorttotalen
per apparaat per uur. Alleen vaste vendor/cloud-domeinsuffixen worden
geïndexeerd; opaque identifiers worden waar mogelijk gemaskeerd. Sinds 0.3.6 worden uitsluitend gefilterde firmware-URL-kandidaten opgeslagen; geen
query's, TLS-decryptie, MAC/UUID of volledige headers in de DB. Raw PCAP alleen
in expliciete begrensde opnamevensters buiten de SQLite-bestanden.
Verkeer / domeinen worden 90 dagen bewaard; de hostlijst is begrensd op
50.000 uurverwijzingen en de wijzigingshistorie op 10.000 regels. Een domein
of grote hoeveelheid verkeer is op zichzelf geen OTA-bewijs. Geen IPv6,
QUIC-SNI, volledige TCP-reassembly, encrypted DNS, ECH of hardware-offload-bypass.
Live monitoring moet nog op de doelrouter getest worden. Een bestaande
Ethernet-PCAP kan éénmalig via dezelfde `observe`-stdin worden ingevoerd;
herhaalde invoer telt dezelfde pakketten opnieuw mee. Geen automatische
firmwaredownload uit versleuteld HTTPS-verkeer.

### Nog niet volledig onderzochte publieke updatebronnen

```bash
docker exec openlinkplay-lab-monitor python /app/ota_monitor.py probe-sources
```

De eenmalige, handmatig gestarte test gebruikt uitsluitend vaste
gedocumenteerde URL's: oude 7688-catalogi op s000 en s001, een s011 MCU-link,
legacy redirects, Rakoit/Uyesee, Linkplay release-CDN, de China S3-bucket
uit de publieke Audio Pro update-tool-link, en reeds bekende moderne OTA-API's.
De China S3-test vraagt alleen de eerste publieke lijstpagina op; er wordt
geen verdere pagina- of objectenumeratie gestart. GET/HEAD is beperkt,
geen redirects, geen authenticatie of project-/apparaat-ID-gissingen,
geen automatische retry op 403. De resultaten staan in de monitor en
JSON-export; HTTP 200 / JSON is niet automatisch een firmwarecatalogus.
Deze bronnen zijn leads, geen claim dat ze bereikbaar of volledig leeggehaald zijn.
Expliciet gepubliceerde binaries blijven downloadbaar via OTA & imports.

Zie [UART-tool onderzoeksnotitie](UART_TOOL.md) voor de statische
observaties over TCP 8899. Het Lab stuurt geen UART-commando's.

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
