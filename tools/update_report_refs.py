from docx import Document

path = r"C:\Users\arnav\Downloads\sentinel\Sentinel_MDC_Project_Report.docx"
doc = Document(path)
refs = [
    "[1] Python Software Foundation. Python 3 Documentation. https://docs.python.org/3/.",
    "[2] Python Software Foundation. subprocess — Subprocess management. https://docs.python.org/3/library/subprocess.html.",
    "[3] Python Software Foundation. sqlite3 — DB-API 2.0 interface for SQLite databases. https://docs.python.org/3/library/sqlite3.html.",
    "[4] SQLite Consortium. SQLite Documentation. https://www.sqlite.org/docs.html.",
    "[5] Typer Documentation. Typer, a library for building CLI applications. https://typer.tiangolo.com/.",
    "[6] Rich Documentation. Rich terminal formatting and rendering. https://rich.readthedocs.io/.",
    "[7] Pydantic Documentation. Data validation using Python type annotations. https://docs.pydantic.dev/.",
    "[8] HTTPX Documentation. A next-generation HTTP client for Python. https://www.python-httpx.org/.",
    "[9] Paramiko Documentation. Python implementation of the SSHv2 protocol. https://www.paramiko.org/.",
    "[10] pypdf Documentation. PDF reading and manipulation in Python. https://pypdf.readthedocs.io/.",
    "[11] python-dotenv Documentation. Loading environment variables from .env files. https://github.com/theskumar/python-dotenv.",
    "[12] OpenRouter Documentation. OpenRouter API and model routing. https://openrouter.ai/docs.",
    "[13] Nmap Project. Nmap Reference Guide. https://nmap.org/book/man.html.",
    "[14] Nmap Project. Nmap Network Scanning. https://nmap.org/book/.",
    "[15] Wireshark Foundation. Wireshark User’s Guide. https://www.wireshark.org/docs/wsug_html_chunked/.",
    "[16] Wireshark Foundation. TShark man page and command-line reference. https://www.wireshark.org/docs/man-pages/tshark.html.",
    "[17] ProjectDiscovery. Nuclei Documentation. https://docs.projectdiscovery.io/tools/nuclei/overview.",
    "[18] OWASP Foundation. ZAP Baseline Scan Documentation. https://www.zaproxy.org/docs/docker/baseline-scan/.",
    "[19] OWASP Foundation. Web Security Testing Guide. https://owasp.org/www-project-web-security-testing-guide/.",
    "[20] OWASP Foundation. OWASP Top 10:2021. https://owasp.org/Top10/.",
    "[21] MITRE. ATT&CK Enterprise Matrix. https://attack.mitre.org/matrices/enterprise/.",
    "[22] National Institute of Standards and Technology. Technical Guide to Information Security Testing and Assessment, SP 800-115. https://csrc.nist.gov/publications/detail/sp/800-115/final.",
    "[23] National Institute of Standards and Technology. Artificial Intelligence Risk Management Framework, AI 100-1. https://www.nist.gov/itl/ai-risk-management-framework.",
    "[24] Pytest Documentation. Testing framework for Python. https://docs.pytest.org/.",
    "[25] Hugging Face. PEFT Documentation. Parameter-Efficient Fine-Tuning. https://huggingface.co/docs/peft/.",
    "[26] Hu, E. J. et al. LoRA: Low-Rank Adaptation of Large Language Models. arXiv:2106.09685. https://arxiv.org/abs/2106.09685.",
    "[27] Lewis, P. et al. Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks. NeurIPS, 2020. https://arxiv.org/abs/2005.11401.",
    "[28] Sentinel project repository. README.md, sentinel/agent.py, sentinel/policy.py, sentinel/tools/, sentinel/state_store.py, and training/README.md. Local project sources.",
]
heading_p = next(p for p in doc.paragraphs if p.text.strip() == "REFERENCES")
appendix_p = next(p for p in doc.paragraphs if p.text.strip() == "APPENDIX A: COMMAND REFERENCE")
node = heading_p._p.getnext()
while node is not None and node is not appendix_p._p:
    nxt = node.getnext()
    node.getparent().remove(node)
    node = nxt
for ref in reversed(refs):
    new_p = doc.add_paragraph(ref, style="Body Text")
    heading_p._p.addnext(new_p._p)
doc.core_properties.keywords = "Sentinel, Python, cybersecurity, agentic AI, Nmap, TShark, Nuclei, OWASP, OpenRouter"
doc.save(path)
print(path)
