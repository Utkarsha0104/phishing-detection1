import re
import urllib.parse

def extract_features(url):
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        url_lower = url.lower()
    except Exception:
        domain = ""
        path = ""
        url_lower = url.lower()

    features = []

    # 1. URL Length
    features.append(len(url))

    # 2. IP Address
    features.append(1 if re.search(
        r'(\d{1,3}\.){3}\d{1,3}', domain) else 0)

    # 3. @ Symbol
    features.append(1 if '@' in url else 0)

    # 4. Double Slash after position 8
    features.append(1 if '//' in url[8:] else 0)

    # 5. Dot count in domain
    features.append(domain.count('.'))

    # 6. HTTPS check
    features.append(1 if url.startswith('https') else 0)

    # 7. Suspicious keywords - EXPANDED LIST
    suspicious = [
        'login', 'verify', 'update', 'bank', 'secure',
        'account', 'password', 'confirm', 'signin', 'signup',
        'webscr', 'free', 'lucky', 'prize', 'winner', 'click',
        'urgent', 'alert', 'suspended', 'limited', 'validate',
        'authentication', 'credential', 'billing', 'invoice',
        'paypal', 'netflix', 'amazon', 'apple', 'microsoft',
        'google', 'facebook', 'instagram', 'twitter', 'sbi',
        'hdfc', 'icici', 'axis', 'paytm', 'phonepe', 'gpay',
        'support', 'helpdesk', 'customer', 'service', 'care',
        'recover', 'restore', 'unlock', 'blocked', 'expire',
        'claim', 'reward', 'offer', 'deal', 'discount', 'gift',
        'kyc', 'otp', 'pin', 'cvv', 'card', 'debit', 'credit',
        'netbanking', 'ebay', 'checkout', 'payment', 'transfer',
        'wire', 'western', 'moneygram', 'crypto', 'bitcoin',
        'hack', 'phish', 'scam', 'fraud', 'fake', 'clone'
    ]
    features.append(1 if any(
        word in url_lower for word in suspicious) else 0)

    # 8. Too many subdomains
    features.append(1 if domain.count('.') > 3 else 0)

    # 9. Hyphen in domain
    features.append(1 if '-' in domain else 0)

    # 10. Port number in URL
    features.append(1 if re.search(r':\d+', domain) else 0)

    # 11. URL Shortener
    shorteners = [
        'bit.ly', 'tinyurl', 'goo.gl', 'ow.ly',
        't.co', 'tiny.cc', 'is.gd', 'buff.ly',
        'adf.ly', 'short.link', 'rb.gy', 'cutt.ly'
    ]
    features.append(1 if any(
        s in url_lower for s in shorteners) else 0)

    # 12. Suspicious extension
    features.append(1 if re.search(
        r'\.(exe|zip|rar|bat|cmd|js|vbs|ps1|msi)$',
        url_lower) else 0)

    # 13. Special characters count
    special = (url.count('%') + url.count('=') +
               url.count('?') + url.count('&') +
               url.count('#'))
    features.append(special)

    # 14. Long domain
    features.append(1 if len(domain) > 25 else 0)

    # 15. Too many path slashes
    features.append(1 if path.count('/') > 4 else 0)

    # 16. Fake brand domain
    brands = [
        'google', 'paypal', 'amazon', 'facebook',
        'apple', 'microsoft', 'netflix', 'instagram',
        'twitter', 'sbi', 'hdfc', 'icici', 'axis',
        'paytm', 'phonepe', 'gpay', 'whatsapp',
        'youtube', 'linkedin', 'ebay', 'yahoo'
    ]
    real_tlds = ['.com', '.org', '.net', '.gov', '.edu',
                 '.co.in', '.in', '.io']
    has_brand = any(b in domain for b in brands)
    has_real_tld = any(
        domain.endswith(t) for t in real_tlds)
    features.append(
        1 if has_brand and not has_real_tld else 0)

    # 17. NEW - Hyphen count (more hyphens = more suspicious)
    features.append(domain.count('-'))

    # 18. NEW - Number in domain (paypa1, g00gle)
    features.append(1 if re.search(
        r'\d', domain.split('.')[0]) else 0)

    # 19. NEW - Very long URL path
    features.append(1 if len(path) > 50 else 0)

    # 20. NEW - Multiple dots in suspicious pattern
    features.append(1 if re.search(
        r'(\w+\.){4,}', domain) else 0)

    return features


def predict_url(url):
    features = extract_features(url)
    reasons = []
    score = 0

    if features[0] > 54:
        score += 2
        reasons.append("URL is too long")

    if features[1] == 1:
        score += 5
        reasons.append("URL contains IP address - very suspicious!")

    if features[2] == 1:
        score += 5
        reasons.append("URL contains @ symbol - phishing sign!")

    if features[3] == 1:
        score += 3
        reasons.append("URL has suspicious double slash redirect")

    if features[4] > 2:
        score += 2
        reasons.append("Too many dots in domain")

    if features[5] == 0:
        score += 4
        reasons.append("No HTTPS - website is not secure!")

    if features[6] == 1:
        score += 4
        reasons.append("Contains suspicious keywords")

    if features[7] == 1:
        score += 3
        reasons.append("Too many subdomains - suspicious!")

    if features[8] == 1:
        score += 2
        reasons.append("Hyphen found in domain name")

    if features[9] == 1:
        score += 3
        reasons.append("Suspicious port number in URL")

    if features[10] == 1:
        score += 5
        reasons.append("URL shortener detected - hides real URL!")

    if features[11] == 1:
        score += 5
        reasons.append("Suspicious dangerous file extension!")

    if features[12] > 3:
        score += 2
        reasons.append("Too many special characters")

    if features[13] == 1:
        score += 2
        reasons.append("Domain name is too long - suspicious!")

    if features[14] == 1:
        score += 2
        reasons.append("Too many path segments in URL")

    if features[15] == 1:
        score += 5
        reasons.append("Fake brand domain detected!")

    if features[16] > 1:
        score += 2
        reasons.append("Multiple hyphens in domain - suspicious!")

    if features[17] == 1:
        score += 3
        reasons.append("Numbers replacing letters detected (paypa1, g00gle)!")

    if features[18] == 1:
        score += 2
        reasons.append("Suspiciously long URL path")

    if features[19] == 1:
        score += 3
        reasons.append("Multiple subdomains pattern detected!")

    # Final Decision - threshold lowered to 3
    if score >= 3:
        return "PHISHING ⚠️", "danger", score, reasons
    else:
        return "SAFE ✅", "success", score, reasons