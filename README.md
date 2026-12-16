# didit

## Instalation

1. **Create and activate virtual environment:**

   * **Linux:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Building and running:

### Using docker containers: 
```bash
docker compose up --build
```

### Using normal venv with [Instalation](#Instalation): 

```bash
python3 ledger/app.py 

python3 src/tsa.py
```
