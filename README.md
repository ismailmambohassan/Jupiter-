# Jupiter Fast Foodz — Food Heros Full-Stack POS & Operations System

## Security Setup Before Uploading to GitHub
- `.gitignore` excludes `.env`, `backend/.env`, and `*.db` files so your Safaricom Daraja credentials and SQLite databases are never pushed to GitHub.
- Copy `backend/.env.template` to `backend/.env` on your server and fill in your `MPESA_CONSUMER_KEY`, `MPESA_CONSUMER_SECRET`, `MPESA_PASSKEY`, `MPESA_CALLBACK_URL`, `AFRICASTALKING_API_KEY`, and `APP_AUTH_SECRET`.

## Running the Backend Server
```bash
cd backend
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000
```

## Opening the Frontend
Open `frontend/index.html` in any browser. Sign in as **Owner** and open **API & Backend** to set your backend URL and enable live M-PESA Daraja STK Push confirmation polling.
