Here's a **single, comprehensive prompt** you can paste into **Figma AI (Galileo, Musho, Wireframe Designer, Uizard, etc.)**. It is written to generate an enterprise-grade UI rather than a generic cybersecurity dashboard.

---

# Figma AI Prompt — Nyxel (AI-Augmented Vulnerability Assessment & Penetration Testing Platform)

**Design a modern, enterprise-grade web application named "Nyxel – AI-Augmented Vulnerability Assessment & Penetration Testing Platform". Nyxel is a professional Defense Validation Platform that helps organizations evaluate the effectiveness of their web application security defenses through authorized, controlled attack simulations. The application is designed for penetration testers, security consultants, SOC analysts, DevSecOps engineers, red teams, and enterprise security teams. The platform performs credential stuffing simulations, bot detection evaluation, API abuse testing, web scraping simulations, distributed attack simulations, session security validation, fairness testing, breaking point analysis, proof-of-concept generation, remediation validation, and comprehensive reporting. The interface must communicate professionalism, technical depth, and operational reliability rather than a futuristic hacker aesthetic.**

---

# Overall Design Philosophy

Create an interface that feels like a commercial enterprise product used daily by security professionals.

Primary inspirations:

* Burp Suite Professional
* Nessus Professional
* Datadog
* Microsoft Defender XDR
* CrowdStrike Falcon
* Wiz Security Platform
* Palo Alto Cortex
* GitHub Actions
* VS Code
* Grafana

Avoid inspiration from:

* Neon hacker dashboards
* Cyberpunk interfaces
* Excessive glow
* RGB lighting
* Hexagon backgrounds
* Matrix effects
* Overuse of gradients
* Sci-fi UI

The dashboard should look like software sold to Fortune 500 companies.

---

# Design Language

Style:

* Enterprise SaaS
* Information-dense
* Technical
* Minimalistic
* Functional
* Clean hierarchy
* Flat design
* Small rounded corners (6–8px)
* Thin borders
* High readability

Do not prioritize aesthetics over usability.

---

# Color Palette

Background

```
#0B0F19
```

Panels

```
#151D30
```

Cards

```
#1A243A
```

Borders

```
#222E4B
```

Primary Text

```
#F1F5F9
```

Secondary Text

```
#94A3B8
```

Muted Labels

```
#64748B
```

Primary Accent

```
#2563EB
```

Success

```
#10B981
```

Warning

```
#EAB308
```

High

```
#F97316
```

Critical

```
#EF4444
```

Information

```
#3B82F6
```

Hover State

```
#2B385B
```

Selected Row

```
#1D4ED8
```

---

# Typography

Primary Font

Inter

Secondary Font

JetBrains Mono

Sizes

Navigation

14px

Body

13px

Tables

12px

Console

12px Monospace

Headings

18px

Section Headers

15px

Metrics

24px Semi-Bold

---

# Application Layout

Use a professional desktop layout.

```
+-------------------------------------------------------------------------------------------------------+
| Logo | Target URL | Environment | Start | Pause | Resume | Stop | Export | User Profile | Notifications|
+-------------------------------------------------------------------------------------------------------+

| Sidebar | Main Workspace | Inspector Panel |

|                                                                                                       |

| Footer Status Bar                                                                                     |
+-------------------------------------------------------------------------------------------------------+
```

---

# Left Sidebar (260px)

Sections

## Dashboard

* Overview
* Active Assessment
* Assessment History

---

## Target Configuration

* Target URL
* Scope
* Include Domains
* Excluded Paths
* Recursive Crawl Toggle

---

## Authentication

* Session Cookies

* Bearer Token

* Storage State Import

* Login Credentials

---

## Network Configuration

* Proxy Rotation

* Proxy Pool

* Custom User-Agent

* Request Timeout

* Thread Count

* Request Delay

---

## Assessment Modules

Checkbox list

✓ Credential Stuffing Tester

✓ Web Scraping Simulator

✓ API Abuse Tester

✓ Bot Detection Evaluator

✓ Distributed Attack Simulator

✓ Session Security Tester

✓ Fairness Under Pressure Tester

✓ Breaking Point Analyzer

✓ Automated Reconnaissance

✓ Proof-of-Concept Generator

✓ Remediation Validator

✓ Analysis Engine

---

## Reports

* Executive Summary

* Technical Report

* PoC Package

* Remediation Roadmap

* Historical Reports

---

## Settings

* General

* Appearance

* Integrations

* Notifications

* Team Management

---

# Top Navigation Bar

Contains

Nyxel Logo

Current Target URL

Environment Dropdown

Production

Staging

Development

Assessment Controls

Start Assessment

Pause

Resume

Stop

Export

Search

Notifications

User Profile

Organization Selector

---

# Main Workspace

Tabbed interface

Tabs

Assessment

Live Traffic

Attack Timeline

Defense Analytics

Findings

Reports

Console

---

# Assessment Dashboard

Top metric cards

Overall Progress

82%

Modules Completed

10 / 12

Requests Sent

4,238

Endpoints Discovered

184

Attack Success Rate

21%

Defense Trigger Rate

78%

Breaking Points

3

Critical Findings

2

Average Response Time

248 ms

Current Throughput

165 req/sec

Estimated Completion

04:18 Remaining

---

# Live Module Execution Table

Columns

Module

Current Stage

Status

Execution Time

Requests

Findings

Confidence

Progress

Example rows

Automated Recon

Completed

Technology Detection

12 sec

142

0

100%

Credential Stuffing

Running

Adaptive Pattern

01:42

985

2

93%

Web Scraping

Running

Behavior Simulation

02:10

1,421

1

88%

API Abuse

Queued

—

—

—

—

—

Breaking Point Analyzer

Waiting

—

—

—

—

—

Report Generator

Pending

—

—

—

—

—

Status colors

Running

Blue

Completed

Green

Failed

Red

Paused

Yellow

Queued

Gray

---

# Attack Timeline

Horizontal timeline

Reconnaissance

↓

Technology Fingerprinting

↓

Authentication Validation

↓

Endpoint Discovery

↓

Credential Stuffing

↓

API Abuse

↓

Bot Simulation

↓

Distributed Requests

↓

Defense Trigger

↓

Breaking Point

↓

Analysis

↓

Report Generation

Every stage has timestamps

Duration

Completion percentage

---

# Defense Analytics Dashboard

Professional charts

Defense effectiveness

Rate limiting comparison

False Positive Rate

False Negative Rate

Detection Timeline

Traffic Distribution

Attack Success Rate

Average Response Time

CPU Utilization

Memory Usage

Latency Increase

Requests Per Second

Heatmap of affected endpoints

Radar chart of security posture

Trend graphs

---

# Findings Table

Professional vulnerability grid

Columns

Severity

Finding

Affected Endpoint

Module

Confidence

CVSS

Status

Date

Example

Critical

Credential Stuffing Bypass

/login

Credential Tester

97%

9.8

Verified

High

Bot Detection Evasion

/products

Bot Evaluator

92%

8.4

Verified

Medium

Weak Session Rotation

/profile

Session Tester

81%

6.5

Pending

---

# Inspector Panel (Right Side)

Tabbed interface

Overview

Evidence

HTTP Request

HTTP Response

Timeline

Remediation

Proof of Concept

---

## Overview

Finding Name

Severity Badge

CVSS Score

Confidence

Affected Endpoint

Attack Module

Business Impact

Technical Description

---

## Evidence

Triggered Defenses

Detection Logs

Screenshots

Timeline

Breaking Point

Matched Rules

Payload Used

Observed Behavior

Confidence Score

---

## HTTP Request

Syntax-highlighted HTTP request

Copy Button

Replay Button

Download Button

---

## HTTP Response

Headers

Status Code

Body

Cookies

Response Time

Rendered HTML Preview

---

## Timeline

Millisecond event sequence

Attack Started

Defense Triggered

Detection

Breaking Point

Attack Completed

---

## Remediation

Root Cause

Recommended Fix

Priority

Estimated Effort

References

Compliance Mapping

Expected Improvement

---

## Proof of Concept

Step-by-step reproduction

Attack script

Curl example

Python script

PowerShell script

Replay Button

Download ZIP

---

# Console Panel

Docked at bottom

JetBrains Mono

Scrollable

Realistic output

```
[INFO] Starting assessment...

[DISCOVERY]
184 endpoints identified

[AUTH]
Session validated

[CRAWLER]
Technology detected:
NGINX
Node.js
Express

[CREDENTIAL TEST]
Adaptive Attack Pattern
Threads: 50
Attempt 41
Detection Threshold: 47

[BOT SIMULATION]
Stealth Chromium Enabled

[API ABUSE]
Burst Rate: 185 req/sec

[BREAKING POINT]
Rate Limiter Saturated

Latency Increase
+382 ms

CPU
94%

Memory
88%

[ANALYSIS]
Fairness Score
92%

False Positive
1.8%

False Negative
3.2%

Generating Executive Report...

Assessment Completed
```

---

# Footer Status Bar

Engine

Nyxel Core Engine v2.4

Workers

24

Proxy

Rotating (5)

Memory

1.4 GB

CPU

42%

Current Throughput

162 req/sec

Storage

Cached

Auto Save

Enabled

Last Save

14:32:48

---

# Additional Pages

Also generate designs for

1. Dashboard Overview

2. New Assessment Wizard

3. Assessment History

4. Breaking Point Analysis

5. Defense Analytics

6. Findings Explorer

7. Asset Inventory

8. Report Center

9. Team Management

10. Settings

11. Remediation Dashboard

12. Executive Report Preview

---

# Visual Components

Use

Professional data tables

Status badges

Progress bars

Line charts

Area charts

Heatmaps

Timeline components

Metric cards

Activity feeds

Expandable side panels

Search bars

Advanced filters

Context menus

Breadcrumbs

Tooltips

Accordion panels

Code editors

JSON viewers

HTTP viewers

Terminal windows

Dense data grids

---

# UX Guidelines

Everything should feel fast, responsive, and built for analysts who spend hours reviewing assessments.

Prioritize:

* Information density
* Fast navigation
* Minimal clicks
* Readability
* Clear visual hierarchy
* Consistent spacing
* Enterprise accessibility
* Technical credibility

The final design should resemble a commercial security product that could realistically compete with Burp Suite Enterprise, Nessus, Wiz, Microsoft Defender XDR, or CrowdStrike Falcon, while maintaining a unique identity centered on **Defense Validation** rather than traditional vulnerability scanning.
