# Patch First

**A scanner found 92 security holes. Which one do you fix tonight?**

[Open the live page](https://rbbtz.github.io/patch-first/)

![A swarm of dots, one for each hole, spread from unlikely to certain with one coral dot at the far right](docs/screenshot.png)

## The problem

Security scanners sort by severity, which says how bad a hole would be and nothing about whether anyone uses it. A small team gets a long list where half the lines look urgent.

I read the versions that Apache Superset 3.0.0 shipped, 112 packages in all, on December 24, 2026. They had 92 known holes and 34 were rated high or critical. Only one, in brotli 1.0.9, was on the government's list of holes used in real attacks.

## Who it is for

**Primary user:** an engineer or product manager who owns a service and has no security team.

**Job to be done:** before I interrupt the sprint, tell me what truly cannot wait.

## What it does

| Feature | Why it is there |
|---|---|
| Three piles: tonight, this week, next release | A decision, not a score |
| The swarm | Shows how few holes are likely to be attacked |
| Version to move to | The fix sits beside the reason |
| Paste a dependency file | Works on package.json, package-lock.json and requirements.txt |
| Saved sample | The page still works without a connection |

## How it works

1. [OSV](https://osv.dev) lists the known holes in each exact version.
2. [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) says which have been used in attacks. Those go in the first pile whatever their score.
3. [FIRST](https://www.first.org/epss/) gives the chance of an attack in the next 30 days. At 10% or more, a hole goes in the second pile. Severity breaks ties.

The 10% line is my choice. It lives in one place in `src/core.js`.

## Design

Each hole is a dot. Its place is the chance of an attack and its size is the severity, so the eye goes to the far right first.

The colors come from one set in _A Dictionary of Color Combinations_, which Sanzo Wada began in the 1930s. Every project of mine uses the same set. The typeface is Google Sans Flex, under the SIL Open Font License.

## What it cannot tell you

- Whether your code ever reaches the weak part of a package.
- Whether an attack is happening to you. The attack list covers everyone.
- Anything about holes nobody has reported.

## Run it

Plain JavaScript with nothing to install. Serve the folder and open it.

```
python3 -m http.server
npm test
node scripts/snapshot.mjs   # read the sample again
```

## Sources

OSV, CISA Known Exploited Vulnerabilities, FIRST Exploit Prediction Scoring System.

MIT license. Data belongs to its publishers.
