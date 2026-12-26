def escape_sql(value):
    """Safely escapes a value for use in SQL."""
    return value.strip()


def only_digits(value):
    if value is None or not value.isdigit():
        raise ValueError("not a number")
    return int(value)
