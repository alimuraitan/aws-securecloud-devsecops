# GuardDuty triage | three sample findings

I checked the sample flag before assessing severity. All three findings referenced a synthetic instance. The DNS query took priority because the activity originated on the workload. The SSH and port-probe samples describe inbound activity.

## CloudTrail correlation

The [filtered event timeline](../examples/management-events.json) contains 13 management events across ten event types. On 21 December 2026, the detector was created at 03:30:03 UTC. Two CreateSampleFindings calls followed at 03:32:19 and 03:33:09 UTC. The requests were 50 seconds apart. A count of two on a sample is consistent with repeated generation and cannot tell us how many passwords an actor tried.

## 1. Bitcoin-related domain query

**Finding Type** — `CryptoCurrency:EC2/BitcoinTool.B!DNS`<br>
**Severity** — High<br>
**Affected Resource** — Sample EC2 instance `i-99999999`

**Description** — The sample models an instance querying a domain associated with cryptocurrency activity. The action is `DNS_REQUEST` over UDP. The domain field contains the placeholder `GeneratedFindingDomainName`.

**Potential Impact** — Unauthorized mining could consume compute capacity, increase costs and reduce web service performance. A compromised workload could also expose data accessible to its instance role.

**Recommended Action** — For a live alert, confirm the workload's purpose with its owner. Investigate unexpected DNS activity and preserve evidence before disruptive changes.

**Investigation** — The sample records the high severity, sample flag and `Blocked=false`. The record provides no DNS answer, follow-up connection or process evidence. The placeholder domain cannot support a real reputation assessment.

**Conclusion** — The evidence supports a simulated DNS query. It does not establish mining or compromise. The six-step plan below covers escalation for a genuine alert.

## 2. Inbound SSH brute force

**Finding Type** — `UnauthorizedAccess:EC2/SSHBruteForce`<br>
**Severity** — Low<br>
**Affected Resource** — Sample EC2 instance `i-99999999`, TCP port 22

**Description** — The sample describes inbound traffic to TCP port 22. GuardDuty identifies the instance as the target.

**Potential Impact** — Successful unauthorized authentication could expose server data or allow changes to the web application.

**Recommended Action** — Restrict SSH to approved sources, use key-based authentication and investigate unexpected successful sessions. Confirm the current owner of the allowed address when the workstation's public IP changes.

**Investigation** — The sample records a network connection with `Blocked=false`. A live investigation would correlate the source and time with SSH authentication records. Check for successful logins following failures and review changes to authorized keys.

**Conclusion** — The sample contains no evidence of a successful login. The project's earlier SSH timeouts cannot be attributed to this sample.

## 3. Probe of an exposed port

**Finding Type** — `Recon:EC2/PortProbeUnprotectedPort`<br>
**Severity** — Low<br>
**Affected Resource** — Sample EC2 instance `i-99999999`, HTTP port 80

**Description** — The sample shows a `PORT_PROBE` against a simulated host. The resource summary identifies port 80. Additional information lists 443, 22 and 3306.

**Potential Impact** — An exposed service can reveal information about the workload and attract follow-up attempts against vulnerable software.

**Recommended Action** — Confirm which services require public access. Keep the intended web endpoint available, restrict administrative access and remove unnecessary inbound rules.

**Investigation** — The sample records the resource, action and sample flag. For a live event, compare effective security group rules with the approved design. Correlate available VPC flow records and Nginx logs for follow-up requests. A probe may not generate an HTTP request.

**Conclusion** — The sample does not establish that every listed port is open on the project server or that exploitation occurred.

## Incident response plan | Bitcoin-related DNS query

| Step | Decision and evidence |
|---|---|
| 1. Validate the alert | Check the sample flag, finding ID, timestamps and matching CloudTrail requests. Close the present case as a training exercise. Continue the steps below for a genuine alert. |
| 2. Identify the resource | Resolve the actual instance ID, owner, role, network interfaces and business purpose. Confirm whether cryptocurrency activity is authorized. |
| 3. Collect evidence | Preserve the original finding and relevant CloudTrail records. Collect available DNS and flow logs, CPU metrics, process details and active connections. Record times in UTC and preserve disk evidence if warranted. |
| 4. Assess risk | Prioritize repeated queries accompanied by suspicious processes, outbound connections, unexplained CPU usage or unusual role activity. Escalate if these indicators support compromise. |
| 5. Contain the incident | If compromise is credible, coordinate isolation with the service owner, restrict outbound traffic and address exposed credentials. Preserve investigative access and arrange a clean replacement if needed. |
| 6. Document the decision | Record the analyst, timeline, supporting evidence, confidence, containment rationale and follow-up owner. Verify service health and monitor for recurrence before closing a live case. |

**Exercise disposition** — Closed as a confirmed sample. No containment action was required for these findings.

## AWS references

- [Generating sample findings in GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [GuardDuty EC2 finding types and recommended actions](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html)
