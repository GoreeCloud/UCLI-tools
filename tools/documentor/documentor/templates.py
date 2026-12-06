"""Built-in, non-executable Markdown templates; no filesystem or network access."""
from .formats import DocumentError, validate_text

TEMPLATES = {
    "letter": (("title", "recipient", "body", "sender"),
               "# {title}\n\nDear {recipient},\n\n{body}\n\nSincerely,\n{sender}\n"),
    "report": (("title", "summary", "findings", "next_steps"),
               "# {title}\n\n## Executive summary\n\n{summary}\n\n## Findings\n\n{findings}\n\n## Next steps\n\n{next_steps}\n"),
    "meeting": (("title", "date", "attendees", "agenda", "decisions", "actions"),
                "# {title}\n\nDate: {date}\n\nAttendees: {attendees}\n\n## Agenda\n\n{agenda}\n\n## Decisions\n\n{decisions}\n\n## Action items\n\n{actions}\n"),
    "procedure": (("title", "purpose", "prerequisites", "steps", "validation", "rollback"),
                  "# {title}\n\n## Purpose\n\n{purpose}\n\n## Prerequisites\n\n{prerequisites}\n\n## Steps\n\n{steps}\n\n## Validation\n\n{validation}\n\n## Rollback\n\n{rollback}\n"),
}


def catalog():
    return {"templates":[{"name":name,"fields":list(fields)} for name,(fields,_) in sorted(TEMPLATES.items())]}


def render(name, values):
    if not isinstance(name, str) or name not in TEMPLATES:
        raise DocumentError("unknown template")
    fields, source = TEMPLATES[name]
    if not isinstance(values, dict) or set(values) != set(fields):
        raise DocumentError("template requires exactly the listed fields")
    for field in fields:
        validate_text(values[field])
        if field in ("title","recipient","sender","date","attendees") and "\n" in values[field]:
            raise DocumentError("single-line template field contains newline")
    return validate_text(source.format_map(values))
