"""
Constants and configuration values for ClaudeCode.
"""

import os

# API Configuration
API_KEY_ENV = 'ZAI_API_KEY'
DEFAULT_BASE_URL = os.environ.get('ZAI_BASE_URL') or 'https://api.z.ai/api/anthropic'
DEFAULT_CLAUDE_MODEL = os.environ.get('CLAUDE_MODEL') or 'glm-5.4'
DEFAULT_TIMEOUT_SECONDS = 300  # GLM-5.4 always thinks before answering
DEFAULT_MAX_RETRIES = 3
RATE_LIMIT_BACKOFF_MAX = 30  # Maximum backoff time for rate limits

# Token Limits
PROMPT_TOKEN_LIMIT = 32768  # Output budget per filter call, thinking included
MAX_DIFF_CHARS = 1_500_000  # Beyond this the diff is left out and files are read instead

# Exit Codes
EXIT_SUCCESS = 0
EXIT_GENERAL_ERROR = 1
EXIT_CONFIGURATION_ERROR = 2
EXIT_FINDINGS = 3  # Scan worked; findings reached fail-on-severity

# Subprocess Configuration
SUBPROCESS_TIMEOUT = 1200  # 20 minutes for Claude Code execution


def cli_model_name(model: str) -> str:
    """Model name for the Claude CLI, which needs a [1m] suffix to use GLM-5.4's full context."""
    return f'{model}[1m]' if model == 'glm-5.4' else model
