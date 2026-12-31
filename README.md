# DEATH-HUB

A Discord scam-awareness and defensive public-source research bot.

## Requirements
- Python 3.12+
- A Discord application and bot
- A hosting service that supports Python workers

## Run locally
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
```
Set `DISCORD_TOKEN` as an environment variable, then run:
```bash
python main.py
```

## SKYHOST
- Runtime: Python 3.12
- Service: Worker
- Install command: `pip install -r requirements.txt`
- Start command: `python main.py`
- Environment variable: `DISCORD_TOKEN` (paste the token privately in SKYHOST Variables only)

## Notes
- The bot syncs its slash commands at startup.
- The starter version includes 100 slash commands with working local checks, templates and safe-source guidance.
- Some commands are research guides/templates rather than live third-party API integrations.
- Case and watchlist commands are templates in this starter build; persistent database storage is a future upgrade.
- Never commit a bot token or other secrets to GitHub.
- Do not use this bot to identify, track, harass or expose private individuals.
