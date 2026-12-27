# Contributing to XQUIC

> [简体中文文档 CONTRIBUTING-zh-CN](./docs/docs-zh/CONTRIBUTING-zh.md)

Thank you for investing your time in contributing to our project! All types of contributions are encouraged and valued. As a contributor, here are the guidelines we would like you to follow:

- [Contributing to XQUIC](#contributing-to-xquic)
  - [Code of Conduct](#code-of-conduct)
  - [Submitting an Issue](#submitting-an-issue)
    - [Questions](#questions)
    - [Bugs](#bugs)
    - [Security Vulnerability](#security-vulnerability)
    - [New Features](#new-features)
  - [Submitting a Pull Request](#submitting-a-pull-request)
    - [Contributor License Agreement (CLA)](#contributor-license-agreement-cla)
    - [Contributing Documentation](#contributing-documentation)
    - [Contributing Code](#contributing-code)
      - [Initial Setup](#initial-setup)
      - [Working Branch](#working-branch)
      - [Commit Messages](#commit-messages)
      - [Tests](#tests)
      - [Rebase and Squash](#rebase-and-squash)
      - [Pull Request](#pull-request)
      - [Code Review](#code-review)
  - [Code Style](#code-style)
  - [All-contributors](#all-contributors)

## Code of Conduct

Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md) to keep our community approachable and respectable.

## Submitting an Issue

Please follow the [template](https://github.com/alibaba/xquic/issues/new) for reporting any issues.

### Questions

GitHub Discussions is an open forum for conversation among maintainers and the community. If you have a question about this project, how to use it, or just need clarification about something, please open a new Discussion topic in our [discussion forums](https://github.com/alibaba/xquic/discussions).

### Bugs

If you run into an error or bug with the project, you can help us by submitting a GitHub Issue.
Please try to create bug reports that are:
* _Reproducible_. Include steps to reproduce the problem.
* _Specific_. Include as much detail as possible: which version, what environment, etc.
* _Unique_. Do not duplicate existing opened issues.
* _Scoped to a Single Bug_. One bug per report.

### Security Vulnerability

Vulnerability information is extremely sensitive, please do not open a GitHub Issue.
If you have discovered potential security vulnerability in this project, please send an e-mail to xquic@alibaba-inc.com. You can review our [security policy](https://github.com/alibaba/xquic/security/policy) for more details.

### New Features

If the project doesn't do something you need or want it to do, you can submit an Github Issue to request a new feature. Please try and be clear about why existing features and alternatives would not work for you.

If you are suggesting a feature that you are intending to implement, please create an issue first to communicate your proposal so that the community can review and provide feedback. Getting early feedback will help ensure your implementation work is accepted by the community. This will also allow us to better coordinate our efforts and minimize duplicated effort.

## Submitting a Pull Request

### Contributor License Agreement (CLA)

See the [contribution gates](harness/development/delivery.md#contribution-gates)
for when to sign the [Contributor License Agreement](https://cla-assistant.io/alibaba/xquic).
Signing lets us accept your contributions and credit you as an author. Active
contributors might receive a separate invitation to join the core team and gain
merge permissions.

### Contributing Documentation

Documentation is an important part of our project. If you wish to help us improve, update or translate the documentation, please don’t hesitate! We welcome your participation to help make the documentation better.

Documentation undergoes the same review process as code. Feel free to submit a Pull Request even if you're just rewording a sentence to be more clear, or fixing a typo.

### Contributing Code

We use the "Fork and Pull" model to contribute to the XQUIC codebase.

A rough outline of an ideal contributors' workflow is as follows:

#### Initial Setup

For instructions regarding development environment setup, please visit the quickstart guide.

#### Working Branch

Use the [working-branch rules](harness/development/README.md#working-branch)
to select the branch name and start it from the refreshed upstream base.

#### Commit Messages

Use the [commit message format](harness/development/README.md#commit-messages).

#### Tests

Follow the [validation rules](harness/development/validation.md), including the
local pre-PR gate and the coverage required for your change.

#### Rebase and Squash

For the conditions that require a rebase or squash, see the
[contribution gates](harness/development/delivery.md#contribution-gates).
After refreshing your local base, you can rebase your development branch:

```bash
git checkout {branch-name} 
git rebase main
```

Now, it may be desirable to squash some of your smaller commits down into a small number of larger more cohesive commits. You can do this with an interactive rebase:

```bash
git rebase -i main
```

This will open up a text editor where you can specify which commits to squash.

#### Pull Request

Use the [publication workflow](harness/development/delivery.md#publication-workflow)
and the [PR body rules](harness/development/delivery.md#mechanism) for issue
linkage and validation evidence.

#### Code Review

All code submissions will be rigorously reviewed and tested. Reviewers may have questions, check back on your PR to keep up with the conversation.

Check the [contribution gates](harness/development/delivery.md#contribution-gates)
before merging a PR.

## Code Style

Follow the [XQUIC C style](harness/development/coding.md#c-style).

## All-contributors

XQUIC participants: Taobao Technology Department, Damo Academy XG Lab, and other teams from Alibaba Group who provided help in deployment of this project.

In no particular order, thanks to these excellent individuals who contributed code to XQUIC or provided great help to the survival of this project.

* 左春伟(平兴)
* 胡军伟(苍茫)
* 施威(不达)
* 洪海(孤星)
* 李鼎(哲良)
* 杜叶飞(淮叶)
* 朱宇(黎叔)
* 罗凯(懿彬)
* 曾柯(毅丝)
* 徐盟欣(象谦)
* Bai Shi(白石)
* 周瑞琪(凼凼)
* 李亮(海苍)
* @chinsyo
* @L1MeN9Yu
* @flx413
* @robinhzp
* @contrun
* @eltociear
* @happyomg
* @driventokill
* @chenzhanfeng
* @CherylQL
* @wangweiwei1188
* @yunwei37
* @keengo99
* @ruanshanshan
* @alagoutte
* @MPK1
* @tang-mouren

This list will be continuously updated. Contributions are welcome!
