# Contributing

Claw-Aegis is maintained as an open-source security project. Before opening a
pull request:

1. Explain the threat model or maintenance problem being addressed.
2. Add or update a focused regression test for behavior changes.
3. Run `npm test` and include the result in the pull request description.
4. Avoid real secrets, personal data, or third-party exploit targets in test
   fixtures.

For new detection rules, document the layer, the intended signal, known false
positives, and why the rule belongs in the default configuration. Maintainers
may request a narrower pattern or a test that demonstrates safe behavior.

