import os
import logging
import discord
from discord.ext import commands
from deathhub.commands import register_commands

logging.basicConfig(level=logging.INFO)
TOKEN = os.getenv("DISCORD_TOKEN")

class DeathHub(commands.Bot):
    async def setup_hook(self):
        register_commands(self)
        synced = await self.tree.sync()
        logging.info("Synced %s application commands", len(synced))

intents = discord.Intents.default()
bot = DeathHub(command_prefix="!", intents=intents)

@bot.event
async def on_ready():
    logging.info("DEATH-HUB online as %s", bot.user)

if __name__ == "__main__":
    if not TOKEN:
        raise RuntimeError("DISCORD_TOKEN is missing. Set it in your hosting provider's environment variables.")
    bot.run(TOKEN)
