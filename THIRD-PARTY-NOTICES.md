# Third-party notices

## ThreatDefence, agentic-attack-detections

<https://github.com/ThreatDefence/agentic-attack-detections>, read at commit `7078bdb` (2026-12-31).

Adapted in `worker.js`: the patterns for kinds of attack (`ATTACK_KINDS`), the default user-agents and
test words of attack frameworks (`FRAMEWORK_UA`, `TOOL_MARK`), the callback-service names
(`CALLBACK_HOST`), the page-reader names (`AGENT_READER`), the lists behind `API_DOCS`, the numbers
behind `THINK_PAUSES`, and the paths of the AI-assistant decoys. In `test.mjs`: most of the ordinary
requests that must not count as an attack. All were rewritten for a Worker; faults are ours.

```text
MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
