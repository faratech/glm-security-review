# GLM Security Review

A GitHub Action that reviews code changes for security vulnerabilities using GLM-5.4. It reviews pull requests and direct pushes to your main branch.

This is a fork of [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) (MIT). It isn't affiliated with or endorsed by Anthropic or Z.ai. The Claude Code CLI is still the engine, pointed at Z.ai's Anthropic-compatible endpoint.

> **Your code is sent to Z.ai.** That includes the diff and any repository file the reviewer opens, for private repositories too.

## Setup

1. Add a repository secret named `ZAI_API_KEY`. Use a standard Z.ai API key: the Coding Plan terms exclude calling the API from your own applications, which the false-positive check does.
2. Copy [`examples/security-review.yml`](examples/security-review.yml), or [`examples/nightly-security-review.yml`](examples/nightly-security-review.yml) for one review a night, to `.github/workflows/security-review.yml`, and replace the placeholder with a commit SHA from this repository.

To add it to every repository you own, run [`scripts/enroll_repos.py`](scripts/enroll_repos.py). It shows the plan first, and makes the changes with `--apply`. Public repositories review every PR and push, and private ones review nightly to save Actions minutes. Run it again after creating a repository.

Self-hosted runners need Git 2.41 or later. GitHub-hosted ones already have it.

Keep `fetch-depth: 0` and `persist-credentials: false` on the checkout. Push reviews need the history, and the reviewer shouldn't be able to read a GitHub token from `.git/config`.

## What happens

| Event | Reviewed | Where findings go |
|---|---|---|
| Pull request, and each later push to it | The whole PR diff | Inline comments. Findings already posted aren't repeated. |
| Push to main, private repository | The pushed commits | One issue per push, leaving out findings already in an open or closed issue |
| Push to main, public repository | The pushed commits | Code scanning alerts, visible only to people with write access |
| Nightly or manual run | Everything since the last successful nightly review | The same as for a push |
| Push made up only of merged PRs whose review succeeded | Nothing | Already reviewed in the PR |
| PR from a fork, or from Dependabot | Nothing | The job says it was skipped. The change is reviewed once it's merged. |

**Findings don't fail the check by default.** Set `fail-on-severity` to change that. **A review that doesn't complete always fails the check**, so a timeout or API error never looks like a clean result. If Z.ai reports its rate limit, the review waits for a turn within `timeout-minutes`.

Code scanning alerts from this action don't close themselves when the code is fixed, because each push is reviewed separately. Dismiss them by hand.

## Inputs

| Input | Default | Description |
|---|---|---|
| `zai-api-key` | required | Z.ai API key |
| `model` | `glm-5.4` | GLM model |
| `base-url` | `https://api.z.ai/api/anthropic` | Anthropic-compatible endpoint |
| `fail-on-severity` | `none` | `none`, `low`, `medium` or `high` |
| `comment-pr` | `true` | Comment on pull requests |
| `report-push` | `true` | Report push findings as issues or code scanning alerts |
| `upload-results` | `true` | Upload results as an artifact. Never done for pushes to public repositories. |
| `exclude-directories` | | Comma-separated directories to skip |
| `timeout-minutes` | `30` | Time limit for the analysis, retries included |
| `false-positive-filtering-instructions` | | File in your repository. See [docs](docs/custom-filtering-instructions.md). |
| `custom-security-scan-instructions` | | File in your repository. See [docs](docs/custom-security-scan-instructions.md). |

Outputs: `status` (`ok`, `skipped` or `error`), `findings-count` and `results-file`.

## Security model

The code under review is treated as untrusted:

- The model gets only file reading and search, confined to the checkout. It has no shell, network or write access.
- Settings, hooks, MCP servers and `CLAUDE.md` files in the repository are ignored.
- The model's process gets the Z.ai key but no GitHub token, and sees a copy of the files without `.git`.
- Custom instruction files are read from the base branch, so a PR can't change its own review.
- Images, HTML and mentions in model output are neutralized before posting.

**This doesn't make it immune to prompt injection.** Code can still try to persuade the model not to report something. Treat a clean review as one signal, not as approval.

Files containing an `@generated` marker are left out of the diff. They're listed in the job summary, since anyone can add that marker.

## Development

```bash
pip install -r claudecode/requirements.txt pytest pytest-xdist
pytest claudecode -n auto
(cd scripts && bun test)
```

To try it on an existing pull request, see [`claudecode/evals`](claudecode/evals/README.md).

The Python package is still called `claudecode` so that upstream changes merge cleanly.

## License

MIT, see [LICENSE](LICENSE).
