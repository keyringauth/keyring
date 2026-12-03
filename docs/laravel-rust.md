# Laravel for Rust

Keyring has an early implementation for [Laravel for Rust](https://crates.io/crates/laravel-rust): the `laravel-keyring` crate in [`rust/`](../rust/laravel-keyring/README.md). It shares no code with the PHP package, but it shares a database and the [HTTP contract suite](../contract/README.md), so the routes, JSON and status codes are the same.

Its documentation is its own set of pages, one for each of these: start at [Keyring for Rust](rust/README.md). [Differences From PHP](rust/differences.md) lists everything the crate does differently, or doesn't do yet.

The sections this page used to hold have moved:

## Introduction

See [Keyring for Rust](rust/README.md).

## Status

See [Installation](rust/installation.md#introduction).

## What's Supported

See [Differences From PHP](rust/differences.md) and the [crate's README](../rust/laravel-keyring/README.md#whats-ported).

## Installing It

See [Installation](rust/installation.md#installing-keyring).

## Registering It

See [Installation](rust/installation.md#installing-keyring) and [Preparing Your User Model](rust/installation.md#preparing-your-user-model).

### Registration, Resets and Password Changes

See [Registration](rust/sign-in-flow.md#registration), [Changing the Password](rust/protected-changes.md#changing-the-password) and [Password Rules](rust/protected-changes.md#password-rules).

### Email Changes

See [Changing the Email Address](rust/protected-changes.md#changing-the-email-address).

### Email Codes and Code Factors of Your Own

See [Email Codes](rust/factors.md#email-codes) and [Writing a Code Factor](rust/factors.md#writing-a-code-factor).

### Flow Emails

See [Emails a Flow Needs](rust/security-log-and-emails.md#emails-a-flow-needs).

### Single Sign-On

See [Single Sign-On](rust/sso.md).

#### Building on Keyring's Drivers

See [Building on Keyring's Drivers](rust/sso.md#building-on-keyrings-drivers).

#### Your Own Routes for Single Sign-On

See [Signing Up With a Provider](rust/sso.md#signing-up-with-a-provider).

### Impersonation

See [Impersonation](rust/impersonation.md).

### Risk Signals

See [Risk](rust/risk.md).

### Policies and the Pipeline

See [Deciding Per User and Attempt](rust/policies.md#deciding-per-user-and-attempt) and [The Verification Pipeline](rust/sign-in-flow.md#the-verification-pipeline).

### The Two User Types

See [The Two User Types](rust/installation.md#the-two-user-types).

### Middleware

See [The Session Middleware](rust/devices-and-sessions.md#the-session-middleware).

### Your Own Routes

See [Step-Up](rust/step-up.md).

### A Settings Page

See [Your Settings Page](rust/quick-start.md#your-settings-page).

### Requiring a Second Factor

See [Requiring a Second Factor](rust/policies.md#requiring-a-second-factor).

### Events

See [Events](rust/events.md).

### Console Commands

See [For Administrators](rust/devices-and-sessions.md#for-administrators), [Pruning](rust/devices-and-sessions.md#pruning), [Sweeping Ended Sessions](rust/devices-and-sessions.md#sweeping-ended-sessions) and [Importing Two-Factor Data](rust/upgrading-from-fortify.md#importing-two-factor-data).

## Settings

See [Configuration](rust/configuration.md).

## Routes and JSON

See [Routes](rust/sign-in-flow.md#routes), and each page's own Routes section.

### Pages and Redirects

See [Pages](rust/sign-in-flow.md#pages) and [Responses](rust/sign-in-flow.md#responses).

## Running on More Than One Server

See [A Shared Lock Store](rust/security.md#a-shared-lock-store) and [Trusted Proxies](rust/security.md#trusted-proxies).

## Caveats

See [Differences From PHP](rust/differences.md).
