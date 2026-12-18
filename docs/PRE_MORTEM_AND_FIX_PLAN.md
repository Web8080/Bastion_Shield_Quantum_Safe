<!-- Author: Victor Ibhafidon in collaboration with Muse -->

# Bastion Shield Quantum Safe: pre-mortem and fix plan

Date: 18 December 2026. Status: approved by Victor Ibhafidon, 18 December 2026.
Wedge and assessment-first fix plan adopted. GitHub push approved with
reference implementation and assessment engine framing.

## Verdict in one line

As a general enterprise dashboard competing with IBM, SandboxAQ, Keyfactor,
Entrust, DigiCert and Palo Alto Networks, this product will fail. As a
focused, integration-first migration evidence and remediation system for a
specific regulated segment, sold first as a productised assessment with
software behind it, it has a real chance.

## The pre-mortem: it is December 2028 and we failed

We built a polished dashboard. Demos went well. Security architects said
the risk scoring and Mosca view were clever. Then every deal died in the
same four places.

First, discovery. The enterprise asked us to connect to their estate:
two clouds, Active Directory Certificate Services, a Venafi or Keyfactor
instance, ServiceNow, GitHub, Kubernetes, network TLS endpoints and an
HSM estate. Our scanner read pasted text and local directories. Their
inventory already lived in tools they paid for, and our manually seeded
inventory was a toy next to millions of certificates. We were asking them
to maintain a second source of truth, and nobody maintains a second
source of truth.

Second, procurement. Security review asked for SSO and SCIM, role-based
access, audit export to their SIEM, data residency, penetration test
results, SOC 2 or ISO 27001, support SLAs, and evidence the company
would exist in five years. We were one person, no customers, no
certifications, and a hand-written pure Python cryptographic
implementation. Correct and interoperability-verified did not matter.
Enterprise security teams do not adopt unvalidated cryptography from a
solo founder, and they were right not to.

Third, budget. There was no budget line called post-quantum dashboard.
The money sat inside PKI modernisation, certificate lifecycle automation,
cloud migration and compliance programmes owned by incumbents who bundled
PQC readiness into renewals. NCSC timelines were guidance, not law, so
the UK buyer could always defer one more year. The US deadline money
flowed to vendors already inside federal supply chains.

Fourth, remediation. Our product told them what was wrong. Their problem
was fixing it across legacy systems, vendors and change freezes. A
dashboard that creates work without removing work gets cancelled at
renewal, if it is ever bought.

We did not fail because the cryptography was wrong. We failed because
enterprise adoption is an integration, trust, budget and remediation
problem, and we built a visibility demo.

## Evidence behind that story

- Only 38% of organisations were actively preparing for PQC in the 2026
  Entrust and Ponemon study, down from 41%, with visibility the top
  barrier at 41%, budget concerns at 39% and lack of in-house expertise
  at 38%. Demand is real but budget and ownership are weak.
- DigiCert's 2026 outlook found 87% planning or testing but only 7% with
  more than half their certificates quantum-safe or hybrid. The top
  deployment barrier was legacy system complexity at 26%, ahead of
  performance and budget at 19% each.
- The leading discovery tools are Keyfactor AgileSec, SandboxAQ AQtive
  Guard, IBM Quantum Safe, Entrust, Palo Alto Networks (ex-Venafi and
  CyberArk) and QuSecure, all quote-priced enterprise products, several
  attached to PKI and certificate platforms the customer already owns.
- Services are about 62% of PQC market spend. Enterprises are buying
  migration help, not only software.
- Most organisations get PQC key exchange free through browser, cloud,
  CDN and firewall updates. The specialist product only matters where
  they run their own PKI, long-lived data, regulated systems or legacy
  estates. That narrows the real market hard.

## Failure modes ranked

| # | Failure mode | Likelihood | Impact | Early warning sign |
|---|---|---|---|---|
| 1 | Inventory is not connected to the real estate, so it goes stale and nobody trusts it | Very high | Fatal | Pilot needs manual CSV uploads after week two |
| 2 | Incumbent bundles PQC readiness into PKI or certificate renewal | Very high | Fatal | Buyer says "our Keyfactor or DigiCert renewal covers this" |
| 3 | No budget owner, NCSC guidance treated as deferrable | High | Fatal | Champion cannot name the budget line in first call |
| 4 | Procurement trust gate: no SSO, RBAC, SIEM export, pen test, SOC 2, support model | High | Fatal | Security questionnaire stalls over 30 days |
| 5 | Hand-written cryptography scares security review | High | High | First technical call becomes a FIPS 140-3 interrogation |
| 6 | Dashboard creates work, remediation stays manual | High | High | Users export to spreadsheet and work there |
| 7 | Solo founder bus factor and support fear | High | High | Buyer asks who answers at 3am and who else is on the team |
| 8 | Wrong segment: selling to large enterprise first, 12 to 18 month cycles | High | High | No paid pilot inside 90 days |
| 9 | Performance and size overhead of PQC breaks their legacy path, blamed on us | Medium | Medium | Hybrid pilot fails on middleboxes or MTU limits |
| 10 | Quantum timeline slips or AI cryptanalysis hype distorts priorities | Medium | Medium | Buyer waits for "the real deadline" |

## What enterprise actually buys

1. Discovery that connects, agentless first: cloud KMS and certificate
   managers (AWS, Azure, GCP), AD CS, Keyfactor, Venafi, DigiCert and
   Entrust APIs, TLS endpoint scanning, GitHub and GitLab code scanning,
   Kubernetes cert-manager, ServiceNow CMDB reconciliation.
2. One inventory they do not maintain by hand, deduplicated, with owner,
   expiry, algorithm, key size, protocol and dependency data.
3. Evidence an auditor accepts: CBOM in CycloneDX, reports mapped to
   NCSC milestones, CNSA 2.0, NIST IR 8547, and sector rules such as
   DORA, NIS2 and PCI DSS where relevant.
4. Remediation that removes work: tickets created in Jira and
   ServiceNow with owner and due date, CI policy gates that block new
   RSA and ECDSA, certificate renewal automation hooks, vendor
   dependency letters generated from the inventory.
5. Deployment they can approve: SaaS with UK or EU residency, or
   self-hosted in their cloud, SSO with SAML and OIDC, SCIM, RBAC,
   audit log export, encryption with their KMS keys.
6. Cryptography from validated modules in the production path. Our
   ML-KEM and ML-DSA implementation is a reference and test asset, not
   the production engine. Production uses OpenSSL 3.5, liboqs or the
   customer's HSM and KMS.
7. A company that survives procurement: pen test, security page, DPA,
   subprocessors list, support hours, roadmap, references.

## The fix plan

### 1. Pick a wedge, stop selling to "enterprise"

Recommended wedge: UK regulated mid-size organisations and suppliers who
must show NCSC 2028 discovery evidence to customers, auditors or
insurers, but are too small for IBM or SandboxAQ pricing and too complex
for spreadsheets. Financial services, energy and utilities, healthcare
suppliers, and defence supply chain firms below prime level.

Why this wedge: the 2028 milestone is discovery and a plan, which is
exactly what we can deliver first. Mid-size buyers decide in weeks, not
18 months. Energy and utilities also connects to the Bastion Operate
sector work, so one domain story compounds.

Explicitly not first: global banks, US federal primes, anyone whose PKI
platform renewal already includes a PQC module.

### 2. Sell the assessment first, software second

Productised offer: "NCSC 2028 readiness assessment, fixed price, four
weeks." Deliverables: connected discovery across agreed sources, CBOM,
risk-ranked migration plan, board report, vendor dependency letters.
Software is the engine that produces it and stays behind as the system
of record on subscription.

This matches where the money is (services first), creates references and
revenue before platform maturity, and every assessment teaches us which
integrations actually matter.

### 3. Integration before features

Build order, gated by design partner demand, not by our imagination:

1. TLS endpoint scanner plus certificate transparency and expiry view.
2. AWS ACM and KMS, Azure Key Vault, GCP Certificate Manager connectors.
3. AD CS and cert-manager discovery.
4. GitHub code scanning in CI with policy gate for new classical crypto.
5. ServiceNow and Jira ticket creation for remediation.
6. CBOM import from Keyfactor, DigiCert and Entrust so we sit above
   incumbents instead of replacing them.

Rule: no new dashboard view until a connector feeds it real data.

### 4. Trust gate before enterprise sales

- SSO (OIDC first), RBAC, audit export, tenant isolation.
- Self-hosted deployment option in customer cloud.
- Independent penetration test, security page, DPA, data residency.
- Production cryptography boundary documented: validated modules only,
  our pure Python ML-KEM and ML-DSA labelled reference implementation.
- Support model written down honestly, including founder-led limits.

### 5. Remediation, not reporting

Every finding must end in one of three states: ticket created with
owner, policy gate blocking recurrence, or risk accepted with expiry and
approver. If a screen does not move a finding to one of those states, it
is decoration.

### 6. Pricing that fits the wedge

Assessment fixed fee in the low five figures. Platform subscription per
estate size, published starting price, annual. No quote-only enterprise
theatre for mid-size buyers. Incumbents hide pricing, transparency is a
weapon at this segment.

### 7. Validation experiments, 30, 60, 90 days

Days 1 to 30: interview 15 target buyers (CISO, PKI lead, compliance
lead in wedge segment). Success: 10 confirm 2028 evidence pressure and
name a budget owner. Kill signal: fewer than 5 can name who pays.

Days 31 to 60: sell 3 paid assessments at any price that proves budget.
Success: 2 paid, 1 design partner sharing real estate data. Kill
signal: only free pilots offered.

Days 61 to 90: deliver assessments, measure connector coverage: what
percentage of their real crypto estate did we discover without manual
entry. Success: over 80% automated coverage on agreed sources and the
customer asks to keep the platform. Kill signal: coverage under 50% or
customer returns to spreadsheet.

If kill signals fire, pivot to pure services and open-source the
scanner, or fold the capability into Bulwark governance as a module.
Do not keep building platform features on hope.

### 8. What to stop

- Stop adding dashboard views with demo data.
- Stop positioning against IBM Quantum Safe head-on. Position as the
  fast, transparent, UK-timeline-native option for the segment IBM
  ignores.
- Stop implying production cryptography is hand-written. Lead with
  validated modules, keep our implementation as proof of understanding
  and interoperability testing.
- Stop chasing large enterprise logos before three mid-size references.

## Decisions needed from Victor

1. Approve the wedge (UK regulated mid-size and supply chain) or name a
   different first segment.
2. Approve assessment-first selling, or insist on software-only.
3. GitHub repo: push now as public proof point, or keep private until
   the wedge and trust story are set. Recommendation: push, but frame
   the README as reference implementation and assessment engine, not as
   an enterprise platform claim.
4. Pricing floor for the first paid assessment.
