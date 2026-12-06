from app.services.models import ParseError, ParseResult
from app.services.parsers.npm import parse_package_lock
from app.services.parsers.pypi import parse_requirements


def parse_dependency_file(filename: str, content: bytes) -> tuple[str, ParseResult]:
    """Pick a parser from the file name. Returns (ecosystem, result)."""
    name = filename.lower()
    if name.endswith(".json"):
        return "npm", parse_package_lock(content)
    if name.endswith(".txt"):
        return "PyPI", parse_requirements(content)
    raise ParseError("Unsupported file. Upload package-lock.json or requirements.txt")
