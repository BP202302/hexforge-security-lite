# Contributing

Contributions are welcome when they improve precision, reduce false positives, improve documentation, or make the Lite edition easier to use.

Please keep Lite focused: passive analysis, clear evidence, conservative severity, and no offensive automation.

## Local workflow

1. Describe the observed behavior and the expected result in an issue or pull request.
2. Keep each change focused and include a reproducible, offline fixture for detection fixes.
3. From the repository root, run:

   ```bash
   python3 -B -m unittest discover -s tests
   python3 -B scripts/self_check.py
   ```

4. Document user-visible changes in `CHANGELOG.md` and update usage examples when needed.

Do not include credentials, real session cookies, personal signup data or reports
from unauthorized targets. Explain the checks you ran and any remaining limits.
Review and validate generated code before submitting it.

Contributions to the original scanner code are under the repository's MIT License.
Keep third-party notices and brand rights intact; see `LICENSE-SCOPE.md`.
