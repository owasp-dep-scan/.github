# Contributing to dep-scan

Thanks for helping out. This guide applies to every repository in the owasp-dep-scan organization that does not have its own CONTRIBUTING.md. Each repository's README, and its AGENTS.md where there is one, explains how to build and test it.

## Before you start

- Open an issue in the relevant repository for bugs and feature requests. For questions and ideas, use [Discussions](https://github.com/owasp-dep-scan/dep-scan/discussions) on the main dep-scan repository.
- Do not report security issues in public. See the repository's SECURITY.md.
- For larger changes, open an issue or a discussion first so we can agree on the approach before you put in the work.

## What helps the project most

The maintainers write most of their code with AI agents, so new code is rarely what holds the project back. What is scarce is evidence: proof, from a source other than the tools themselves, that what dep-scan, blint, dosai and the vulnerability database report is right, complete and fast enough. Contributions of that kind are the ones we value most, and the ones we can act on fastest, because a maintainer can check a reproducer by running it.

- **Labs.** A reproducible scenario: a script that generates the inputs, the exact command, what the output must and must not contain, and how you know. A lab is strongest when an independent oracle proves the expected answer (the advisory itself, the package manager's own resolved tree, a run of the vulnerable code, another disassembler) and when it includes controls, such as a fixed version next to the affected one, a package with a similar name, or a vulnerable function that is present but never called.
- **Gap analysis.** A comparison against something outside the project: an advisory database, a specification such as CycloneDX VDR or CSAF, or what another scanner or an ecosystem's own tools report. The result is a table of what is missing or wrong, with a reproducer for each gap.
- **Adversarial review.** Take a change that has landed, or a release candidate, and try to break what it claims. Say what you tried even when nothing broke. Reviews of our own tests and fixtures are welcome too.
- **Synthetic and differential tests.** Generators that write many unusual inputs from a few axes (a grid), and runs that compare a tool with another one and report where they disagree.
- **Performance profiles.** Wall time, peak memory and output size on a real project, with the versions and the shape of the input, and where the time goes if you can tell. A proposed speed-up should show that the output did not change.
- **Test data.** Public projects, BOMs, binaries or advisories that the tools handle badly, with their licence, pinned by commit or digest.

Each of these has an issue form. The lab format is shared with cdxgen: [labs/README.md](https://github.com/cdxgen/.github/blob/main/labs/README.md) describes it, and [labs/EXAMPLES.md](https://github.com/cdxgen/.github/blob/main/labs/EXAMPLES.md) lists reports from the community that show what good evidence looks like. A lab can live in your own repository, where you keep the credit and the audience for it. Link to it with a permalink pinned to a commit.

Reports without a working reproducer, and reports that only restate a tool's output, may be closed without review. Security vulnerabilities still go through the repository's SECURITY.md, never a public lab.

## How contributions are recognised

- Every commit that uses your report, lab, review or data credits you with a `Reported-by` or `Helped-by` line (see below), and the release notes thank everyone credited in that release.
- A lab that becomes part of the test suite keeps your name in its manifest and fixture, with a link to where it came from.
- Labels show where a contribution stands: `confirmed` when a maintainer has reproduced it, `promoted-to-test` when it runs in the test suite, and `retest-wanted` when the maintainers ask lab authors to run their labs against a release candidate. `good-first-lab` marks an area that needs a lab, with suggested axes and an oracle.
- People who contribute evidence regularly are invited to help triage, and later to review changes in the areas they know.

What counts is the value of the evidence, not the number of issues. A report that finds a serious, new problem, proves the expected answer independently, includes controls and becomes a test is worth far more than many small ones. Duplicates and reports that cannot be reproduced do not count.

## Pull requests

- Keep each pull request focused on one change, and explain what changed and why in plain words.
- Add or update tests and documentation along with the change, and make sure the required checks pass.
- A fix is easiest to review when it starts from a confirmed lab or report, and its tests include the lab's cases.

## Crediting others

If a change uses someone else's work, credit them at the end of the commit message, with a link to where that work is. That work might be a bug report, a reproducer, sample code, a root-cause investigation or an earlier pull request.

```
Reported-by: Jane Doe <12345678+janedoe@users.noreply.github.com>
Link: https://github.com/OWNER/REPO/issues/123
Helped-by: John Roe <87654321+johnroe@users.noreply.github.com>
Link: https://github.com/OWNER/REPO/issues/123#issuecomment-456
```

- `Reported-by` is for the person who filed the bug report the change fixes. `Helped-by` is for anyone else whose ideas, sample code, reproducer or investigation the change uses.
- Use the name on the person's GitHub profile and their GitHub noreply address, `<id>+<login>@users.noreply.github.com`.
- Repeat the same lines under "Credits" in the pull request description.

Maintainers do the same when they merge work that builds on yours. If you want to be credited under a different name or address, or not at all, say so in the issue or pull request.

## Using AI tools

AI coding assistants and agents are welcome here, and the maintainers use them for most of their own work. What we ask in return:

- **Disclose material AI use.** Pick the level that fits in the pull request template, and a maintainer will add the matching label below. Spelling and grammar fixes, translating your own words, and trivial autocomplete do not need disclosure.
- **Own the change.** You are responsible for everything you submit, including anything an agent did on your behalf. Make sure the change works and the tests pass, and be ready to explain and maintain it.
- **Agents act on behalf of a person.** An agent may open pull requests or issues under your own account as long as its AI use is disclosed, and you are the responsible person. A separate automated account must say that it is automated and name the person responsible for it.
- **Respect licenses and privacy.** Only submit content you have the right to contribute. Do not put secrets, credentials or other people's private data into prompts.
- **No low-effort output.** Unreviewed or unverified AI output may be closed without review. This includes AI-generated vulnerability reports without a working reproduction.

| Label        | Meaning                                                                                   |
| ------------ | ----------------------------------------------------------------------------------------- |
| `ai-assist`  | A person did the task, and AI did part of it                                              |
| `ai-pair`    | A person and AI did the task together, and the person understands the internals in detail |
| `ai-copilot` | AI did the whole task and asked a person for decisions and approval along the way         |
| `ai-auto`    | A person set the task, and AI agents carried it through to completion                     |

These levels follow [AI-DECLARATION.md](https://ai-declaration.md). Each repository also has an AI-DECLARATION.md file that describes AI involvement in the repository as a whole.

## Code of conduct

The projects in this organization are OWASP projects. Everyone who takes part in their repositories, issues, discussions and community channels is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
