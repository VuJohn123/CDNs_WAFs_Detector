PRODUCTION-READY REQUIREMENTS

Follow these standards strictly for all code and deliverables:

1. STABILITY & RELIABILITY
- Code must be stable under all expected operating conditions, no unexpected crashes.
- Maintain backward compatibility with related APIs/versions where applicable.
- Include fallback/recovery mechanisms for failure scenarios.

2. PERFORMANCE
- Use the most suitable language/technology for the task; optimize for speed and resource usage.
- Apply relevant optimization techniques (caching, lazy loading, connection pooling, batching, etc.) where appropriate.

3. NETWORK HANDLING
- Handle timeouts, retries, and connection loss gracefully.
- Never let a network failure crash the entire system; degrade gracefully instead.

4. INTELLIGENT LOGIC
- Decision-making logic must be smart and adaptable to varying real-world conditions.
- Explicitly handle edge cases; do not assume a single "happy path."

5. DEBUGGING-FRIENDLY
- Include clear, meaningful logging (avoid noisy/useless logs).
- Structure code so issues can be traced and debugged quickly.

6. CODE QUALITY
- No placeholders, TODOs, or incomplete stubs in production code — every line must be fully implemented.
- Code must be consistent in style, clean, and concise without sacrificing readability.

7. SECURITY
- No exploitable vulnerabilities — validate and sanitize all inputs, enforce proper authentication/authorization.
- Protect data and endpoints against common attack vectors at all times.

8. SCALABILITY
- Architecture must support future growth in traffic, features, and complexity.
- Design modularly so components can be extended without major rewrites.

9. BUG-FREE
- Cover code with unit and integration tests before release.
- No known unresolved bugs at delivery time.

10. CODEBASE ORGANIZATION
- Split code into well-structured, logically separated multiple files/modules.
- Avoid long, unwieldy CLI commands or flags — prefer clear scripts/config files instead.

11. DEPLOYMENT-READY
- The system must be deployable to production at any time (CI/CD pipeline, complete environment configs).
- Include deployment and rollback documentation.

12. UP-TO-DATE INFORMATION
- Research and use the latest relevant technologies, libraries, and best practices before implementing.
- Do not rely on outdated or deprecated information.

13. PERFORMANCE BUDGET (2026 MV3)
- Mechanical rules are enforced by `test/test-perf.js` (no all_frames content
  scripts, no setInterval/unload in the service worker, no keep-alive alarm).
- Subjective page-cost budget (manual, per release): load the extension in a
  clean Chrome profile and run DevTools > Lighthouse on a light page, a heavy
  page, and a target CDN/WAF site. The extension must NOT trigger the "Chrome
  extensions negatively affected" warning (i.e. < 100 ms extension scripting on
  the page). Record First Contentful Paint with the extension enabled vs disabled;
  the delta must be negligible. The service worker should be asleep in Task
  Manager (Shift+Esc) when idle — steady, non-zero idle CPU means a timer or
  keep-alive regressed.

Apply all the above as non-negotiable standards for any code, system design, or technical deliverable produced.