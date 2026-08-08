# SecureCheck AI — Cybersecurity Module (this repo)

This repository contains **only the cybersecurity/security-engineering
module** of the SecureCheck AI project (see team split below). It is a
standalone, dependency-free Python package.

- Package code + its own README: [`cybersecurity/`](cybersecurity/README.md)
- Integration contract for ML/backend teammates: [`INTEGRATION.md`](INTEGRATION.md)
- Deep-dive docs: [`docs/`](docs/)

## Team split

| Role | Owns |
|---|---|
| Frontend developer | React + Tailwind UI |
| ML developer | Models, datasets, training, prediction |
| Backend/database developer | Node.js + Express + MongoDB + APIs |
| **Cybersecurity (this repo)** | Security analyzers, risk engine, threat classification, security reports |

## Quick start

```bash
cd cybersecurity
pip install pytest
pytest                                  # 42 tests
python -m cybersecurity.examples.demo_samples   # live demo output
```

```python
from cybersecurity import SecurityEngine
result = SecurityEngine.analyze({"type": "url", "url": "https://example.com"})
print(result.to_dict())
```

See [`cybersecurity/README.md`](cybersecurity/README.md) for full
architecture and methodology docs, and [`INTEGRATION.md`](INTEGRATION.md)
for exactly how the ML and backend teammates should call into this module.
