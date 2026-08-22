import os
from dotenv import load_dotenv
from langchain_mistralai import ChatMistralAI

# Load environment variables from .env file
load_dotenv()

class Settings:
    MISTRAL_API_KEY: str = os.getenv("MISTRAL_API_KEY", "")
    MODEL_NAME: str = os.getenv("MODEL_NAME", "mistral-large-latest")
    
    # Server Configuration
    HOST: str = os.getenv("HOST", "127.0.0.1")
    PORT: int = int(os.getenv("PORT", 8000))

settings = Settings()

def get_llm():
    """
    Returns a configured ChatMistralAI instance using the MISTRAL_API_KEY from .env.
    """
    if not settings.MISTRAL_API_KEY:
        raise ValueError("MISTRAL_API_KEY is missing in your .env file!")
        
    return ChatMistralAI(
        api_key=settings.MISTRAL_API_KEY,
        model=settings.MODEL_NAME,
        temperature=0.2,
    )
