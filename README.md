# Friss 🍃

Friss — Reels-központú közösségi alkalmazás. A projekt böngészőben futó webes/PWA változatot és Electron-alapú asztali alkalmazást tartalmaz.

> **Fontos:** ez a repository a forráskódot tartalmazza. Kész Windows `.exe` telepítő jelenleg nincs feltöltve. A GitHub **Code → Download ZIP** funkcióval a forrás tölthető le.
> Az alkalmazás jelenlegi adatbázis- és hitelesítési megoldása fejlesztési/bemutató célú; éles, nyilvános szerveren való használat előtt biztonsági felülvizsgálat szükséges.

## Követelmények

- Node.js 18 vagy újabb
- npm

## Indítás (webes verzió)

```bash
npm install
npm start
```

Ezután nyisd meg: http://localhost:3000

Az adatbázis és a JWT-titok automatikusan létrejön a `data/` mappában. Ezeket a fájlokat ne töltsd fel nyilvános repositoryba.

## Fiókok és adminisztráció

A projekt nem hoz létre előre beállított vagy nyilvánosan ismert admin-fiókot. Első indítás után regisztrálj saját felhasználót. Nyilvános üzemeltetés előtt külön biztonsági felülvizsgálat és biztonságos adminisztrációs folyamat kialakítása szükséges.

## Telepíthető PWA

A webes alkalmazás HTTPS-en kiszolgálva kompatibilis böngészőből telepíthető (Chrome/Edge: telepítés vagy „Hozzáadás a kezdőképernyőhöz”). A PWA önmagában nem biztosít nyilvános szervert; ahhoz külön hosting és szerveroldali konfiguráció kell.

## Windows asztali változat

A projekt Electron belépési pontot tartalmaz. Fejlesztői indítás:

```bash
npm install
npm run start:app
```

Kész Windows telepítő/portable `.exe` csomag készítése és közzététele külön buildelési lépés; ilyen bináris ebben a repositoryban jelenleg nincs.

## Projektfelépítés

- `server.js` – Express API és szerver
- `db.js` – SQLite-adatbázis réteg (sql.js)
- `public/` – felhasználói felület és PWA fájlok
- `electron/` – Electron asztali belépési pont

## Kizárt helyi adatok

A `data/`, `uploads/`, `.env`, `node_modules/` és buildelt `dist/` mappák nincsenek verziókezelés alatt. Ne tölts fel adatbázist, személyes feltöltést, jelszót vagy titkos kulcsot.
