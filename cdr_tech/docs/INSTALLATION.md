# Installation Guide

## Prerequisites
- Python 3.10+
- Linux or macOS (Windows supported via WSL)
- SQLite3

## Standard Online Installation
1. Clone the repository and navigate into the project directory.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the setup script to initialize directories, databases, and YARA rules:
   ```bash
   chmod +x setup.sh
   ./setup.sh
   ```
4. Start the application:
   ```bash
   python3 app.py
   ```
5. Access the Web Interface at `http://localhost:5001`.
