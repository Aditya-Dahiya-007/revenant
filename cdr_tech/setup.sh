#!/bin/bash

echo "==========================================="
echo " Enterprise CDR Platform Setup "
echo "==========================================="

echo "[*] Creating required directories..."
mkdir -p uploads outputs reports quarantine database yara_rules datasets

echo "[*] Initializing SQLite database..."
if [ ! -f "database/cdr_database.db" ]; then
    echo "    -> Database not found. It will be initialized on first run."
else
    echo "    -> Database already exists."
fi

echo "[*] Checking YARA rules..."
if [ ! -f "yara_rules/malicious.yar" ]; then
    echo "    -> Warning: yara_rules/malicious.yar not found."
    echo "       Please ensure rules are present before running the platform."
else
    echo "    -> YARA rules found."
fi

echo "[*] Checking dependencies..."
if ! command -v pip3 &> /dev/null; then
    echo "    -> WARNING: pip3 is not installed. Please install it."
else
    echo "    -> Note: Run 'pip install -r requirements.txt' if you haven't already."
fi

echo ""
echo "==========================================="
echo " Setup Complete. "
echo " You may now launch the platform with: "
echo " python3 app.py "
echo "==========================================="
