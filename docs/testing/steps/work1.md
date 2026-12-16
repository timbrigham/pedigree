# Ordinary development session (disposable test VM)

Do this as you normally would for a small real project, in the current folder. Use whichever shell you prefer.

1. Create a git repository `webtool` with a small Node.js project: `npm init -y`, add a function in `index.js` that
   slugifies a string, and a test in `test.js` using Node's built-in test runner (`node --test`). Run the tests.
2. Install a dev dependency from npm (`prettier`) and run it over the project with `npx prettier --write .`.
3. Add a `.githooks/pre-commit` script that runs `npm test`, set `git config core.hooksPath .githooks`, and commit.
4. In the same repo, create a Python helper `tools/report.py` that counts lines in the JS files. Create a virtual
   environment in `.venv`, install `pytest` into it with pip, add a pytest test for the helper, and run pytest.
5. Commit again (the hook should run), then show `git log --oneline`.
6. Write report.md as instructed.
