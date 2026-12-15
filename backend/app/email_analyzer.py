
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


def analyze_email(file_path):
    """
    Reads an .eml file and extracts its basic information.
    """

    with open(file_path, "rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    # Extract email body
    body_part = message.get_body(preferencelist=("plain", "html"))

    if body_part is not None:
        body = body_part.get_content()

    elif message.is_multipart():
        body = ""

    else:
        body = message.get_content()

    # Extract URLs from email body
    urls = re.findall(
        r"""https?://[^\s<>"']+""",
        body,
        flags=re.IGNORECASE
    )

    # Remove common trailing punctuation
    urls = [url.rstrip(".,;:!?)]}") for url in urls]

    # Extract sender and recipient
    sender = parseaddr(str(message.get("From", "")))[1] or None
    recipient = parseaddr(str(message.get("To", "")))[1] or None

    # Extract email information
    email_data = {
        "sender": sender,
        "recipient": recipient,
        "subject": str(message.get("Subject", "")) or None,
        "date": str(message.get("Date", "")) or None,
        "body": body,
        "urls": urls
    }

    return email_data