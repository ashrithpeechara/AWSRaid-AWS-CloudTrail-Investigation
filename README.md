 <div align="center">

# AWSRaid – Cloud Forensics Investigation

### AWS CloudTrail Log Analysis Using Splunk Enterprise

<p>
  <img src="https://img.shields.io/badge/Platform-CyberDefenders-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Category-Cloud%20Forensics-purple?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Tool-Splunk%20Enterprise-black?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Focus-AWS%20CloudTrail-orange?style=for-the-badge" />
</p>

**Investigation of suspicious AWS activity, unauthorized S3 access, security configuration modifications, and IAM persistence mechanisms.**

</div>

---

## 1. Overview

AWSRaid is a Cloud Forensics challenge from CyberDefenders that focuses on investigating suspicious activities within an AWS cloud environment using AWS CloudTrail logs and Splunk Enterprise.

The scenario involves an organization that reported unusual access to its cloud resources and potential unauthorized data exposure. The investigation focuses on identifying suspicious authentication activity, examining S3 object retrieval operations, analyzing bucket security configuration changes, and detecting unauthorized IAM identity modifications.

Using Splunk Search Processing Language (SPL), CloudTrail events were filtered, correlated, and examined to reconstruct the sequence of activities associated with the compromised AWS identity.

The investigation demonstrates practical techniques for cloud log analysis, identity investigation, resource access monitoring, and persistence detection.

## 2. Lab Reference

This investigation is based on the AWSRaid challenge available on CyberDefenders.

| Attribute | Details |
|:---|:---|
| Lab Name | AWSRaid |
| Platform | CyberDefenders |
| Category | Cloud Forensics |
| Primary Tool | Splunk |
| Log Source | AWS CloudTrail |
| Investigation Focus | AWS IAM and Amazon S3 |

**Original Challenge:** [AWSRaid – CyberDefenders](https://cyberdefenders.org/blueteam-ctf-challenges/awsraid/)

The challenge focuses on investigating unauthorized access, configuration changes, and persistence mechanisms within an AWS environment.

## 3. Investigation Objectives

- Examine AWS CloudTrail events to identify suspicious authentication activity.
- Investigate potentially compromised IAM identities.
- Analyze unauthorized access to Amazon S3 objects.
- Identify accessed files and their associated storage buckets.
- Detect modifications to S3 public-access configurations.
- Investigate unauthorized IAM account creation.
- Examine IAM group membership modifications.
- Reconstruct the sequence of suspicious cloud activities.

## 4. Environment and Tools

| Component | Description |
|:---|:---|
| Investigation Platform | CyberDefenders |
| SIEM Platform | Splunk Enterprise |
| Log Source | AWS CloudTrail |
| Query Language | Search Processing Language (SPL) |
| Cloud Services | AWS IAM, Amazon S3 |
| Documentation | GitHub |

## 5. Investigation Methodology

The investigation followed a structured approach, beginning with CloudTrail log discovery and authentication analysis before progressing into S3 resource access, security configuration changes, and IAM identity management.

### 5.1 CloudTrail Log Discovery

The initial step was to identify the AWS CloudTrail dataset available within Splunk and understand the distribution of recorded AWS API operations.

**SPL Query:**

```spl
index=aws_cloudtrail
| stats count by eventName
| sort - count
```

**Command Explanation:**

- `index=aws_cloudtrail` searches the CloudTrail index.
- `stats count by eventName` groups events by AWS API operation and calculates their frequency.
- `sort - count` arranges the results in descending order.

This provided an overview of the available AWS operations and helped identify relevant event categories for further investigation.

### 5.2 Authentication Analysis

The investigation began with AWS ConsoleLogin events to examine authentication activity and identify potentially suspicious account access.

**SPL Query:**

```spl
index=aws_cloudtrail eventName="ConsoleLogin"
| table _time userIdentity.type userIdentity.userName userIdentity.arn sourceIPAddress responseElements.ConsoleLogin errorMessage
| sort _time
```

The following fields were examined:

| Field | Investigation Purpose |
|:---|:---|
| `_time` | Authentication event timestamp |
| `userIdentity.type` | AWS identity type |
| `userIdentity.userName` | Account associated with the event |
| `userIdentity.arn` | AWS identity reference |
| `sourceIPAddress` | Originating IP address |
| `responseElements.ConsoleLogin` | Authentication result |
| `errorMessage` | Authentication failure details |

Authentication patterns were further examined by grouping login attempts according to username and source IP address.

**SPL Query:**

```spl
index=aws_cloudtrail eventName="ConsoleLogin"
| stats count AS total_logins
  count(eval(responseElements.ConsoleLogin=="Success")) AS successful
  count(eval(responseElements.ConsoleLogin=="Failure")) AS failed
  BY userIdentity.userName sourceIPAddress
| sort - failed
```

**Command Explanation:**

- `stats` performs statistical calculations on matching events.
- `count` calculates the number of matching records.
- `eval` evaluates conditions for successful and failed authentication.
- `AS` assigns readable names to calculated fields.
- `BY` groups the results by username and source IP.

This analysis helped distinguish successful authentication attempts from failures and identify unusual login patterns.

The investigation identified repeated failed authentication attempts followed by successful access involving a suspicious IAM identity.

**Evidence – Authentication Investigation**

<div align="center">

<img src="screenshots/AWS-01-console-login.png" width="95%" alt="AWS ConsoleLogin events" />

<p><b>Figure 01:</b> AWS ConsoleLogin events and authentication records.</p>

<img src="screenshots/AWS-02-login-analysis.png" width="95%" alt="Authentication analysis" />

<p><b>Figure 02:</b> Authentication activity grouped by username and source IP.</p>

<img src="screenshots/AWS-03-login-statistics.png" width="95%" alt="Login statistics" />

<p><b>Figure 03:</b> Statistical analysis of successful and failed authentication attempts.</p>

</div>

### 5.3 Amazon S3 Object Access Investigation

Following authentication analysis, attention shifted to Amazon S3 activity.

The objective was to determine when the compromised identity first accessed an S3 object and identify the associated storage resource.

The `GetObject` API operation was used to identify object retrieval activity.

**SPL Query:**

```spl
index=aws_cloudtrail
userIdentity.userName="helpdesk.luke"
eventSource="s3.amazonaws.com"
eventName="GetObject"
| sort 0 _time
| head 1
| table _time eventName userIdentity.userName sourceIPAddress requestParameters.bucketName requestParameters.key
```

**Command Explanation:**

- `eventSource="s3.amazonaws.com"` filters S3-related operations.
- `eventName="GetObject"` identifies object retrieval events.
- `sort 0 _time` sorts all matching events chronologically.
- `head 1` returns the earliest matching event.
- `requestParameters.bucketName` identifies the associated bucket.
- `requestParameters.key` identifies the requested object.

The earliest matching event established the starting point for reconstructing the S3 access timeline.

The investigation identified the retrieval of an object named `prototype.obj` from a research-related storage bucket.

**Evidence – First S3 Object Access**

<div align="center">

<img src="screenshots/AWS-04-first-s3-access.png" width="95%" alt="First S3 object retrieval" />

<p><b>Figure 04:</b> Earliest identified S3 GetObject operation.</p>

</div>

### 5.4 Identification of Sensitive File Access

The investigation continued by examining S3 object retrieval records for engineering-related files.

A regular expression was used to identify object keys ending with the `.dwg` extension.

**SPL Query:**

```spl
index=aws_cloudtrail
userIdentity.userName="helpdesk.luke"
eventSource="s3.amazonaws.com"
eventName="GetObject"
| where match('requestParameters.key', "(?i)\.dwg$")
| table _time requestParameters.bucketName requestParameters.key sourceIPAddress
| sort _time
```

**Regular Expression Explanation:**

| Expression | Purpose |
|:---|:---|
| `(?i)` | Enables case-insensitive matching |
| `\.` | Matches a literal period |
| `dwg` | Matches the file extension |
| `$` | Matches the end of the filename |

The search identified an engineering CAD drawing named `Product2_CAD_Designs.dwg`.

The associated S3 bucket and retrieval timestamp were recorded as part of the investigation evidence.

This finding demonstrated access to engineering-related data stored within the organization's cloud environment.

**Evidence – DWG File Retrieval**

<div align="center">

<img src="screenshots/AWS-05-dwg-file-access.png" width="95%" alt="DWG file retrieval investigation" />

<p><b>Figure 05:</b> S3 object retrieval involving an engineering CAD drawing.</p>

</div>

### 5.5 S3 Configuration Change Investigation

The next stage focused on identifying modifications to S3 bucket security configurations.

Initially, all S3 event types were enumerated to understand the available API activity.

**SPL Query:**

```spl
index=aws_cloudtrail eventSource="s3.amazonaws.com"
| stats count by eventName
| sort - count
```

Among the identified operations, `PutBucketPublicAccessBlock` was selected for further investigation.

This AWS API operation modifies the public-access block configuration associated with an S3 bucket.

**SPL Query:**

```spl
index=aws_cloudtrail eventSource="s3.amazonaws.com" eventName="PutBucketPublicAccessBlock"
| table _time userIdentity.userName userIdentity.arn sourceIPAddress requestParameters.bucketName requestParameters.PublicAccessBlockConfiguration
```

The initial search identified a relevant configuration modification event.

The raw CloudTrail event was then inspected to examine the complete request parameters.

**SPL Query:**

```spl
index=aws_cloudtrail eventName="PutBucketPublicAccessBlock"
| table _time _raw
```

The raw event contained the public-access configuration parameters.

The following settings were examined:

| Configuration Parameter | Observed Value |
|:---|:---:|
| BlockPublicAcls | `false` |
| IgnorePublicAcls | `false` |
| BlockPublicPolicy | `false` |
| RestrictPublicBuckets | `false` |

All four public-access protection settings were disabled in the recorded configuration request.

This represents a significant security concern because the modification weakens the bucket's public-access restrictions.

However, disabling these settings alone does not establish that the bucket was publicly accessible. The bucket policy and ACL configuration would also need to be examined.

**Evidence – S3 Configuration Modification**

<div align="center">

<img src="screenshots/AWS-06-s3-event-analysis.png" width="95%" alt="S3 event distribution" />

<p><b>Figure 06:</b> Enumeration of AWS S3 API operations.</p>

<img src="screenshots/AWS-07-public-access-change.png" width="95%" alt="S3 public access block event" />

<p><b>Figure 07:</b> Identification of the S3 public-access configuration modification.</p>

<img src="screenshots/AWS-08-public-access-configuration.png" width="95%" alt="Raw CloudTrail configuration event" />

<p><b>Figure 08:</b> Inspection of the raw CloudTrail event and public-access configuration parameters.</p>

</div>

### 5.6 IAM User Creation – Persistence Investigation

After examining S3 configuration changes, the investigation moved to AWS Identity and Access Management (IAM).

Creating additional IAM identities is a potential persistence mechanism because an attacker may establish another account to retain access to a compromised environment.

The `CreateUser` API event was investigated.

**SPL Query:**

```spl
index=aws_cloudtrail
eventSource="iam.amazonaws.com"
eventName="CreateUser"
| table _time userIdentity.userName requestParameters.userName sourceIPAddress
| sort _time
```

**Command Explanation:**

Two important identity fields were examined:

- `userIdentity.userName` identifies the IAM principal that performed the operation.
- `requestParameters.userName` identifies the IAM username specified in the creation request.

The event established that the compromised identity initiated the creation of an additional IAM user account.

The newly created identity was recorded for further investigation.

Creating an additional identity can provide an attacker with another method of accessing the AWS environment.

**Evidence – IAM User Creation**

<div align="center">

<img src="screenshots/AWS-09-iam-user-creation.png" width="95%" alt="IAM CreateUser event" />

<p><b>Figure 09:</b> CloudTrail evidence of additional IAM user creation.</p>

</div>

### 5.7 IAM Group Membership Modification

The final investigation stage examined whether the newly created IAM identity was assigned to an existing group.

The `AddUserToGroup` API operation was used to investigate the modification.

**SPL Query:**

```spl
index=aws_cloudtrail
eventSource="iam.amazonaws.com"
eventName="AddUserToGroup"
requestParameters.userName="marketing.mark"
| table _time userIdentity.userName requestParameters.userName requestParameters.groupName sourceIPAddress
| sort _time
```

**Command Explanation:**

| Field | Investigation Purpose |
|:---|:---|
| `userIdentity.userName` | Identity performing the operation |
| `requestParameters.userName` | User being added |
| `requestParameters.groupName` | Target IAM group |
| `sourceIPAddress` | Source of the API request |
| `_time` | Time of the group membership modification |

The CloudTrail event confirmed that the newly created IAM identity was added to an administrative group.

This represents a privilege-related security concern because administrative group membership can provide elevated permissions depending on the policies attached to the group.

**Evidence – IAM Group Assignment**

<div align="center">

<img src="screenshots/AWS-10-iam-group-assignment.png" width="95%" alt="IAM AddUserToGroup event" />

<p><b>Figure 10:</b> CloudTrail evidence of IAM group membership modification.</p>

</div>

---

## 6. Investigation Findings

The investigation established several important findings across authentication, S3 access, security configuration, and IAM management.

### Identity Investigation

The authentication analysis identified a compromised IAM identity associated with suspicious login activity.

Subsequent CloudTrail events provided evidence linking this identity to S3 access and additional IAM management operations.

### S3 Resource Investigation

The S3 investigation established:

- The earliest identified object retrieval.
- Access to an engineering-related CAD drawing.
- The storage buckets associated with the retrieved objects.
- A modification to the public-access configuration of an S3 bucket.

### IAM Persistence Investigation

The IAM investigation established:

- Creation of an additional IAM identity.
- Subsequent modification of IAM group membership.
- Assignment of the newly created identity to an administrative group.

These findings demonstrate a progression from suspicious identity access to resource interaction, security configuration modification, and potential persistence establishment.

## 7. Attack Timeline

The following timeline summarizes the sequence of relevant CloudTrail activities identified during the investigation.

| Timestamp | Observed Activity |
|:---|:---|
| 09:55:53 | First identified S3 object retrieval |
| 09:56:07 | Retrieval of an engineering CAD drawing |
| 09:58:01 | Modification of S3 public-access protections |
| 09:59:33 | Creation of an additional IAM identity |
| 09:59:38 | Modification of IAM group membership |

**Investigation Date:** 02 November 2023

The chronological sequence demonstrates how the suspicious activity progressed from cloud resource access to security configuration modification and IAM identity management.

## 8. Indicators of Compromise (IOCs)

The investigation identified several indicators associated with the observed activities.

### Identity Indicators

| Type | Indicator | Context |
|:---|:---|:---|
| IAM Username | `helpdesk.luke` | Compromised identity |
| IAM Username | `marketing.mark` | Newly created identity |
| IAM Group | `Admins` | Administrative group assignment |

### Network Indicators

| Type | Indicator | Context |
|:---|:---|:---|
| IPv4 | `185.192.70.84` | Suspicious authentication activity |
| IPv4 | `185.192.70.71` | First identified S3 retrieval |
| IPv4 | `185.192.70.3` | CAD drawing retrieval |
| IPv4 | `185.192.70.78` | S3 and IAM modification events |

### Cloud Resource Indicators

| Type | Indicator | Context |
|:---|:---|:---|
| S3 Bucket | `research-project-files23411723` | First identified object access |
| S3 Bucket | `product-designs-repository31183937` | CAD drawing storage |
| S3 Bucket | `backup-and-restore98825501` | Public-access configuration modification |
| Filename | `prototype.obj` | Retrieved object |
| Filename | `Product2_CAD_Designs.dwg` | Retrieved CAD drawing |

### AWS API Indicators

- `ConsoleLogin`
- `GetObject`
- `PutBucketPublicAccessBlock`
- `CreateUser`
- `AddUserToGroup`

The structured IOC information is maintained separately in the repository.

**IOC Reference:** [`iocs/ioc-list.csv`](iocs/ioc-list.csv)

These indicators are based on observed lab events. The source IP addresses should not automatically be considered confirmed attacker infrastructure without additional attribution evidence.

## 9. Security Implications

The investigation highlighted several security concerns within the AWS environment.

### Compromised IAM Credentials

Unauthorized use of an existing IAM identity can provide an entry point into cloud resources and potentially expose sensitive organizational information.

### Potential Data Exposure

S3 object retrieval involving research and engineering-related files requires further investigation to establish the extent of data access and possible exfiltration.

### S3 Security Configuration Modification

Disabling all four public-access protection settings weakens the security posture of the affected storage resource.

### IAM Persistence

Creating additional IAM identities can allow an attacker to retain access independently of the original compromised account.

### Administrative Privilege Assignment

Adding an unauthorized identity to an administrative group can increase the potential impact of a compromise by granting access to privileged operations.

## 10. Recommended Remediation

Based on the observed activities, the following security measures are recommended:

1. Investigate and disable compromised IAM credentials.
2. Review IAM users, roles, access keys, and group memberships for unauthorized modifications.
3. Remove unauthorized IAM identities and revoke associated credentials.
4. Restore appropriate S3 Block Public Access configurations.
5. Review S3 bucket policies and ACLs for unintended public permissions.
6. Enable MFA for privileged IAM accounts.
7. Enforce least-privilege access policies.
8. Enable and retain appropriate CloudTrail management and S3 data event logging.
9. Configure alerts for sensitive operations such as `CreateUser`, `AddUserToGroup`, and `PutBucketPublicAccessBlock`.
10. Investigate S3 access records and additional network evidence to determine whether data exfiltration occurred.

## 11. Conclusion

This investigation demonstrated the use of Splunk Enterprise for AWS CloudTrail log analysis and cloud incident investigation.

By examining authentication records, S3 object retrieval events, bucket configuration changes, and IAM management operations, the investigation reconstructed a sequence of suspicious activities involving a compromised AWS identity.

The findings highlighted the importance of monitoring IAM activity, protecting S3 storage configurations, and detecting unauthorized identity creation and privilege modifications.

The lab provided practical experience in cloud forensics, AWS API event analysis, SPL query development, and the investigation of persistence mechanisms within an AWS environment.

---

<div align="center">

### Investigation Completed

**AWSRaid – CyberDefenders**

**Cloud Forensics | AWS CloudTrail | Splunk Enterprise**

<br/>

<a href="https://cyberdefenders.org/blueteam-ctf-challenges/awsraid/">
  Original CyberDefenders Challenge
</a>

</div>