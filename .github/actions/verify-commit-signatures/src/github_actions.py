"""GitHub Actions output: workflow commands and the job summary."""

import os


def escape_command_value(text: str, *, is_property: bool = False) -> str:
    """Escape a workflow-command value so it cannot end the line or start another command."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if is_property else text


def escape_table_pipes(text: str) -> str:
    """Escape "|" so text cannot end a Markdown table cell."""
    return text.replace("|", "\\|")


def write_step_summary(markdown: str) -> None:
    """Append Markdown to the job summary, when running in GitHub Actions."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as summary:
            summary.write(markdown)
