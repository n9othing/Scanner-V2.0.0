📋 Full Feature Overview

This automation framework is designed to streamline the bug bounty reconnaissance pipeline. Here's a breakdown of the implemented features:
🏗 Architecture Map

The scanner follows a modular pipeline architecture, ensuring that each phase feeds into the next while allowing for independent execution:
Code snippet

graph TD
    A[Input: Domain(s)] --> B[Phase 1: Validation & WAF Detection]
    B --> C[Phase 2: Subdomain Enumeration]
    C --> D[Phase 3: Live Host Detection & Tech Fingerprinting]
    D --> E[Phase 4: URL Collection & Crawling]
    E --> F[Phase 5: Directory Discovery]
    F --> G[Phase 6: URL Filtering]
    G --> H[Phase 7: Parameter & Hidden Param Discovery]
    H --> I[Phase 8: Alive Parameter Verification]
    I --> J[Phase 9: Nuclei Vulnerability Scanning]
    J --> K[Phase 10: Reporting & Notifications]

🚀 Key Features

    WAF-Awareness: Detects WAFs (like Akamai or Cloudflare) and automatically adjusts scan velocity with jitter and rate-limiting to avoid IP blocking.  

Dynamic Fingerprinting: Uses technology detection to dynamically select relevant Nuclei templates, focusing scan efforts on applicable vulnerabilities.  

Self-Healing Pipeline: Includes automatic retry mechanisms for tools that time out or encounter temporary network issues.  

False Positive Reduction: Performs secondary verification on high-severity findings by inspecting response headers and bodies, reducing noise in final reports.  

Full Report Export: Generates comprehensive scan summaries in JSON, TXT, and CSV formats, including full request/response evidence for critical findings.  

Hidden Parameter Discovery: Probes for undocumented parameters to uncover hidden attack surfaces.  

Telegram Integration: Sends real-time notifications for scan completion and critical findings.
