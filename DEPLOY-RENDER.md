# Friss — Render telepítés

Ez a csomag az eredeti alkalmazás funkcióit megtartja; csak a feltöltések és az adatbázis könyvtára konfigurálhatóvá vált, hogy tartós tárhelyre kerülhessen.

## Közzététel
1. Töltsd fel a csomagban lévő fájlokat egy GitHub-repozitóriumba (a `social-app` mappa tartalmát, beleértve a `render.yaml` fájlt).
2. Nyisd meg a https://render.com/ oldalt, jelentkezz be, és válaszd a New + → Blueprint.
3. Válaszd ki a GitHub-repozitóriumot, amelybe a fájlokat feltöltötted.
4. A Render a `render.yaml` alapján beállítja a Node.js szolgáltatást.
5. A létrejövő `onrender.com` címen éred el az appot.

## Fontos
- A konfiguráció `starter` csomagot és 1 GB-os tartós lemezt kér, mert az app adatbázist és felhasználói feltöltéseket tárol. Ez fizetős lehet; ellenőrizd a Render aktuális árait a telepítés előtt.
- Nyilvános használat előtt biztonsági felülvizsgálat szükséges. A projekt README-je is fejlesztési/bemutató célúnak nevezi a jelenlegi adatbázis- és hitelesítési megoldást.
- A telepítéshez a Render/GitHub fiókodba be kell jelentkezned; ezt a csomag önmagában nem teszi közzé.
