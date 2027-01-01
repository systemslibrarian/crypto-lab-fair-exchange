"""Public constructor."""

from labkit.game import FxGame


def create_game(exercise="naive", random_bytes=None):
    """Create one fresh game: you are Bob."""
    return FxGame(exercise) if random_bytes is None else FxGame(exercise, random_bytes)


__all__ = ["create_game"]
