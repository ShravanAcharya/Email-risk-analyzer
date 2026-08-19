import re
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse


URGENT_KEYWORDS = [
    "urgent",
    "immediately",
    "act now",
    "account suspended",
    "account will be closed",
    "verify your account",
    "within 24 hours",
    "click here",
    "limited time",
    "password expired"
]


def parse_email(filename):
    with open(filename, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    headers = {
        "From": msg.get("From", ""),
        "Return-Path": msg.get("Return-Path", ""),
        "Received-SPF": msg.get("Received-SPF", ""),
        "DKIM": msg.get("DKIM-Signature", ""),
        "Received": msg.get_all("Received", [])
    }

    body = msg.get_body(preferencelist=("plain", "html"))

    if body:
        body_text = body.get_content()
    else:
        body_text = ""

    return headers, body_text


def analyze_headers(headers):
    findings = []
    score = 0

    spf = headers["Received-SPF"].lower()

    if "fail" in spf:
        findings.append("SPF authentication failed.")
        score += 25
    elif "pass" in spf:
        findings.append("SPF authentication passed.")
    else:
        findings.append("SPF result not available.")
        score += 5

    if not headers["DKIM"]:
        findings.append("DKIM signature not found.")
        score += 15
    else:
        findings.append("DKIM signature found.")

    from_match = re.search(
        r'@([A-Za-z0-9.-]+)',
        headers["From"]
    )

    return_match = re.search(
        r'@([A-Za-z0-9.-]+)',
        headers["Return-Path"]
    )

    if from_match and return_match:
        from_domain = from_match.group(1).lower()
        return_domain = return_match.group(1).lower()

        if from_domain != return_domain:
            findings.append(
                "From domain and Return-Path domain do not match."
            )
            score += 20

    return findings, score


def analyze_body(body):
    findings = []
    score = 0

    body_lower = body.lower()

    # Urgency detection
    found_keywords = []

    for keyword in URGENT_KEYWORDS:
        if keyword in body_lower:
            found_keywords.append(keyword)

    if found_keywords:
        findings.append(
            "Urgent/suspicious language detected: "
            + ", ".join(found_keywords)
        )
        score += min(len(found_keywords) * 5, 20)

    # URL detection
    urls = re.findall(
        r'https?://[^\s<>"\']+',
        body
    )

    if urls:
        findings.append(f"{len(urls)} URL(s) detected.")

        for url in urls:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()

            # Suspicious URL characteristics
            if (
                "@" in domain
                or "-" in domain
                or len(domain.split(".")) > 3
            ):
                findings.append(
                    f"Suspicious URL/domain: {domain}"
                )
                score += 15

    return findings, score


def classify_risk(score):
    if score >= 70:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    else:
        return "LOW"


def generate_report(headers, header_findings,
                    body_findings, score, risk):

    print("\n" + "=" * 55)
    print("             EMAIL RISK ANALYZER")
    print("=" * 55)

    print(f"\nRisk Score: {score}/100")
    print(f"Risk Level: {risk}")

    print("\nHEADER ANALYSIS")
    print("-" * 55)

    for finding in header_findings:
        print("• " + finding)

    print("\nBODY ANALYSIS")
    print("-" * 55)

    for finding in body_findings:
        print("• " + finding)

    print("\nSECURITY RECOMMENDATION")
    print("-" * 55)

    if risk == "HIGH":
        print(
            "Do NOT click links or provide credentials. "
            "Verify the sender through an independent channel."
        )
    elif risk == "MEDIUM":
        print(
            "Treat the email with caution and verify the sender."
        )
    else:
        print(
            "No major phishing indicators were detected, "
            "but remain cautious."
        )

    print("\n" + "=" * 55)


def main():

    print("=" * 55)
    print("             EMAIL RISK ANALYZER")
    print("=" * 55)

    filename = input(
        "\nEnter email file name: "
    )

    try:
        headers, body = parse_email(filename)

        header_findings, header_score = analyze_headers(headers)

        body_findings, body_score = analyze_body(body)

        score = min(header_score + body_score, 100)

        risk = classify_risk(score)

        generate_report(
            headers,
            header_findings,
            body_findings,
            score,
            risk
        )

    except FileNotFoundError:
        print("Error: Email file not found.")


if __name__ == "__main__":
    main()