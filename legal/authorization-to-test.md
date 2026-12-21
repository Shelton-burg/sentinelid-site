# SentinelID — Authorization to Perform Security Assessment

## Parties

**Client** (you, the party authorising the assessment):

- Legal / trading name: ________________________________________
- ABN / ACN: ________________________________________
- Contact person & title: ________________________________________
- Email: ________________________________________

**Assessor:** SentinelID (AI-assisted, human-reviewed external security assessment).
Contact: ________________________________________

---

## 1. What the client authorises

The Client authorises SentinelID to perform a **non-intrusive, external (outside-in)**
security assessment of the assets listed in Schedule A, for the purpose of producing
a point-in-time security score and remediation report.

The assessment is **not** a penetration test and does **not**:

- attempt to bypass authentication or gain unauthorised access,
- exploit, infect, alter, or degrade any system or data,
- brute-force credentials or attempt logins,
- send phishing or social-engineering communications to any person,
- exceed the scope listed in Schedule A.

It **only** observes publicly reachable information the way an outside attacker would
first survey a target (public DNS and certificate records, HTTP(S) responses and
headers, publicly exposed files, email anti-spoofing configuration, and breach-history
lookups against public data sources).

## 2. Client's warranties (important — please read)

The Client warrants that they **own, control, or hold written authority** for every
domain, hostname, and asset listed in Schedule A, and that they have the legal right
to authorise this assessment of those assets.

If Schedule A includes any asset hosted by, shared with, or managed by a third party,
the Client is responsible for confirming that its own assessment does not breach that
third party's terms.

## 3. Scope is limited to what is listed

The assessment covers **only** the assets in Schedule A. If the Client wants
subdomains or email/DNS configuration assessed, that must be explicitly ticked below —
it is **not** assumed.

- [ ] Website / app at: ______________________________________
- [ ] Also assess email anti-spoofing (SPF / DKIM / DMARC) for the domain: ____________
- [ ] Also assess subdomains (requires authority over every subdomain of the domain): ____________

## 4. Point-in-time and no-guarantee (unavoidable honesty)

The report reflects the configuration of the listed assets **at the time of the
assessment**. Security changes constantly. The assessment:

- is **not** a guarantee of security, safety, or immunity from attack,
- does **not** warrant that any asset is or will remain free of vulnerabilities,
- may not detect every weakness, because some weaknesses are only visible with
  intrusive testing (which is outside this engagement).

A score that appears healthy does not mean a system cannot be compromised.

## 5. How findings may be reported

SentinelID may retain an anonymised, de-identified summary of the assessment for
internal quality and product purposes. Identifying asset details are treated as
confidential and will not be published without the Client's separate written consent.

## 6. Client responsibilities

The Client is responsible for:

- actioning or engaging a qualified professional to action any remediation
  recommendations, and
- the security of their own systems after the assessment.

---

## Execution

The person signing below confirms they have authority to bind the Client.

**Client signature:** ______________________________    **Date:** ______________

**Name:** ______________________________

**SentinelID authorisation reference (internal):** ______________________________

---

## Schedule A — Assets in scope

| Asset (domain / hostname / platform URL) | Owner-controlled? (Y/N) | Notes / exclusions |
| --- | --- | --- |
|  |  |  |
|  |  |  |
|  |  |  |
