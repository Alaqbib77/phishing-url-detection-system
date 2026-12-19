# Phishing URL Detection System

**JavaScript | HTML | CSS | Chrome Extension | PhishTank**

## Project Overview

This project is a Chrome extension designed to check URLs for possible phishing risks. It examines different indicators in a URL and classifies the risk as Low, Medium, or High.

## How It Works

The extension uses a weighted scoring system that checks for suspicious URL features, such as:

- Missing HTTPS
- Raw IP addresses
- Suspicious domains
- Unusually long URLs
- PhishTank matches

The extension displays the risk level and explains which phishing indicators were found.

## Extension Screenshots

### Low Risk
![Low Risk Result](low_risk.png)

### High Risk
![High Risk Result](high_risk.png)

## Testing

We tested different URLs and checked how the extension handled normal inputs, invalid URLs, and script-style inputs.

## Technologies Used

- JavaScript
- HTML
- CSS
- Chrome Extensions
- PhishTank

## Limitations

The extension provides an estimate of phishing risk. A Low risk result does not guarantee that a URL is safe.

## My Contributions

I helped design the system architecture, test the URL classifications, and validate the security and functional behavior of the extension.
