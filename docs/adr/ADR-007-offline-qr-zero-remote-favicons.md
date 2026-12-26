# ADR-007: Offline Local QR Decoding & Zero Remote Favicons

- **Status:** APPROVED
- **Date:** 2026-12-26

## Decision
- Decode QR codes strictly on-device using bundled models/native OS frameworks (`CameraX` + bundled decoder on Android; `AVFoundation` + `VNDetectBarcodesRequest` on iOS). Never upload images or QR frames to cloud services.
- Render account icons using privacy-preserving local initials/monograms or bundled static vectors. Never fetch remote `image=` URLs from `otpauth://` URIs or third-party favicon APIs.

## Rationale
Prevents secret image leakage, SSRF/tracking-pixel abuse, and metadata disclosure of which financial/work/personal services a user secures.
