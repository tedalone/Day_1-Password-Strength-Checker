"""Input validation. Error messages never include the password itself."""

MAX_LENGTH = 128  # Bounds processing time for hostile or accidental input.


class ValidationError(ValueError):
    """Raised when input cannot be analysed."""


def validate_password(password: object) -> str:
    """Return the password unchanged if it can be analysed.

    The value is never trimmed, because spaces are valid password characters.

    Raises:
        ValidationError: if the input is not text, is blank, is too long,
            or contains non-printable characters.
    """
    if not isinstance(password, str):
        raise ValidationError("Password must be text.")
    if not password:
        raise ValidationError("Password cannot be empty.")
    if password.isspace():
        raise ValidationError("Password cannot contain only whitespace.")
    if len(password) > MAX_LENGTH:
        raise ValidationError(f"Password cannot exceed {MAX_LENGTH} characters.")
    if not password.isprintable():
        raise ValidationError("Password contains non-printable characters.")
    return password
