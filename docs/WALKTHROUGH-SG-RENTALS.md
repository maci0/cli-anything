# Singapore rental sites walkthrough

One generated CLI per site. Discovery is generic (SSR HTML, JSON-LD, RSC, public JSON). No CAPTCHA solving, CAPTCHA relaying, Kitty CAPTCHA rendering, TLS impersonation, or anti-bot bypass.

Public fetches use HTTP/1.1 with `User-Agent: cli-anything/0.1`, `Accept`, and `Accept-Language`. Challenge HTML or HTTP 403/429 exits `RC=11` (`bot_challenge_required`).

## Build `cli-anything`

```bash
cargo build -p cli-anything
export PATH="$PWD/target/debug:$PATH"
```

## Common generate/build loop

```bash
cli-anything synthesize "$URL" --name "$NAME" --out "$WS"
cli-anything generate "$WS"
cargo build --manifest-path "$WS/generated/Cargo.toml"
CLI="$WS/generated/target/debug/$NAME"
```

Accessibility of CLI output: `"$CLI" … --plain` (linear text, photo URLs, alt text). Structured: `--json`. Listing photos in Kitty: `--images kitty` or `--kitty-images` (explicit only; never mixed into `--json`; listing photos only).

Detail pages: `"$CLI" <resource> get "<id-or-url>"`.

Session reuse (cookie values never on argv):

```bash
"$CLI" … --cookie-jar ./cookies.txt
export NAME_COOKIE_JAR=./cookies.txt
export NAME_COOKIE='name=value; other=value'
```

`--cookie-jar` accepts a Netscape `cookies.txt` or a session config JSON (`{"cookie":"name=value"}` or `{"headers":{"Cookie":"name=value"}}`). `<CLI>_COOKIE` is the uppercase CLI name plus `_COOKIE`.

## EdgeProp

Search HTML is public with a normal User-Agent. Detail HTML may still challenge.

```bash
cli-anything synthesize "https://www.edgeprop.sg/condo-apartment-for-rent?keyword=sea%20view&bedroom_min=3&asking_price_max=5500" --name edgeprop --out /tmp/edgeprop-ws
cli-anything generate /tmp/edgeprop-ws
cargo build --manifest-path /tmp/edgeprop-ws/generated/Cargo.toml
/tmp/edgeprop-ws/generated/target/debug/edgeprop condo-apartment-for-rent list --areas-keywords "sea view" --bedroom-min 3 --asking-price-max 5500 --plain
/tmp/edgeprop-ws/generated/target/debug/edgeprop condo-apartment-for-rent list --areas-keywords "sea view" --json
/tmp/edgeprop-ws/generated/target/debug/edgeprop --help
```

Detail: `/tmp/edgeprop-ws/generated/target/debug/edgeprop condominium get "<listing-url>" --plain`. If the detail page returns `RC=11`, use listing `url` / `images` from search JSON.

## ERA

```bash
cli-anything synthesize "https://www.era.com.sg/property-for-rent" --name era --out /tmp/era-ws
cli-anything generate /tmp/era-ws
cargo build --manifest-path /tmp/era-ws/generated/Cargo.toml
/tmp/era-ws/generated/target/debug/era property-for-rent list --listing-type rent --plain
/tmp/era-ws/generated/target/debug/era listing get "https://www.era.com.sg/listing/1553332946-commercial-for-rent-56-marine-terrace" --plain
```

## 99.co

Homepage HTML may not expose the search API. The public JSON search URL does:

```bash
cli-anything synthesize "https://www.99.co/api/v10/web/search/listings?listing_type=rent" --name ninetynine --out /tmp/99-ws
cli-anything generate /tmp/99-ws
cargo build --manifest-path /tmp/99-ws/generated/Cargo.toml
/tmp/99-ws/generated/target/debug/ninetynine listings list --listing-type rent --plain
```

HTML rent/detail paths that challenge stay `RC=11`. Search JSON already includes price, beds, and photo URLs. Do not use `dw.99.co` (Cloudflare Access).

## PropertyGuru and SRX

Homepages and rent paths currently present a human challenge even with a browser User-Agent. Synthesis exits `RC=11`. Complete an official accessibility path yourself, then import the resulting HAR or cookie file (below).

```bash
cli-anything synthesize "https://www.propertyguru.com.sg/property-for-rent" --name propertyguru --out /tmp/pg-ws
cli-anything synthesize "https://www.srx.com.sg/rent" --name srx --out /tmp/srx-ws
```

## Official accessibility options (you complete these; the CLI does not)

The CLI never relays, solves, or draws a CAPTCHA. Use a first-party path the site or challenge provider already offers:

1. **hCaptcha Accessibility Pass.** If the challenge is hCaptcha, register at [hCaptcha Accessibility](https://www.hcaptcha.com/accessibility) and obtain the official accessibility cookie in your own browser.
2. **Site built-in audio / accessibility challenge.** Open the listing page in a normal browser and complete the site's own audio or accessibility challenge.
3. **Import the resulting session.** Export a HAR 1.2 capture, a Netscape `cookies.txt`, or copy the authorized `Cookie` header. Point the generated CLI at that file.

HAR import for synthesis:

```bash
cli-anything synthesize ./listing-search.har --name propertyguru --out /tmp/pg-ws
cli-anything generate /tmp/pg-ws
```

Cookie jar or session config for later live calls (never harvested automatically):

```bash
# Netscape cookies.txt exported from the browser after you completed the official challenge
/tmp/pg-ws/generated/target/debug/propertyguru property-for-rent list --plain --cookie-jar ./cookies.txt

# Or a session config / raw Cookie header you copied yourself
export PROPERTYGURU_COOKIE_JAR=./session.json
export PROPERTYGURU_COOKIE='name=value; other=value'
```

Challenge pages still fail closed. Cookies do not solve CAPTCHAs; they only reuse a session you already established through the site's official flow.

## Offline fixtures

Scrubbed captures live in `fixtures/sg-rentals/`. PropertyGuru/SRX fixtures are challenge HARs and must exit `RC=11`.
