"""Make text from files and arguments safe to print."""


def clean(value, limit=500):
    """Drop control, format and bidi characters, and cut what is too long."""
    text = "".join(c for c in str(value) if c.isprintable())
    return text if len(text) <= limit else text[:limit - 1] + "…"


class InputError(Exception):
    """Something in a file or on the command line cannot be used."""
