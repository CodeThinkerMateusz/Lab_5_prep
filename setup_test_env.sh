#!/bin/bash

# Tworzenie głównego katalogu archiwum
mkdir -p archive/wing_A/room_101
mkdir -p archive/wing_A/room_102
mkdir -p archive/wing_B/secret_vault

# Plik 1: Poprawny i zweryfikowany
cat <<EOF > archive/wing_A/room_101/scroll_01.txt
id:101
title:Konstytucja 3 Maja
author:Sejm Wielki
status:verified
EOF

# Plik 2: Poprawny, ale NIEzweryfikowany (dla Loggera z Etapu 2)
cat <<EOF > archive/wing_A/room_102/scroll_02.txt
id:102
title:Tajne Plany Obrony
author:Nieznany
EOF

# Plik 3: Inny zweryfikowany plik w innym skrzydle
cat <<EOF > archive/wing_B/secret_vault/data_nexus.db
id:999
title:Klucze Deszyfrujące
status:verified
genre:cryptography
EOF

# Plik 4: Plik z błędem (puste pole statusu)
cat <<EOF > archive/wing_B/secret_vault/corrupted.txt
id:404
title:Zniszczony Dokument
status:
EOF

# Plik 5: Powtórzona nazwa (do sprawdzenia obsługi błędów w Etapie 1)
mkdir -p archive/wing_C
cat <<EOF > archive/wing_C/scroll_01.txt
id:101_dup
title:Kopia Konstytucji
status:verified
EOF

echo "--- Środowisko testowe 'archive/' zostało przygotowane ---"
echo "Statystyki:"
echo "- Pliki zweryfikowane (do linkowania): scroll_01.txt, data_nexus.db, scroll_01.txt (duplikat)"
echo "- Pliki bez statusu (dla Loggera): scroll_02.txt, corrupted.txt"
