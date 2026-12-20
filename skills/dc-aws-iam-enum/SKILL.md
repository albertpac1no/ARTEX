---
name: dc-aws-iam-enum
description: Enumerate AWS IAM permissions and identify privilege-escalation paths from derived credentials.
license: Apache-2.0
metadata:
  artex:
    agents:
    - worker
    roles:
    - cloud
    - exploitation
    phases:
    - exploit
    tags:
    - cloud
    - aws
    - iam
    - privilege-escalation
    risk: high
    source: packages/decepticon/decepticon/skills/standard/cloud/aws-iam-enum/SKILL.md
    license: Apache-2.0
---

> Adapted for ARTEX from an upstream Apache-2.0 skill. Source path,
> license, and hashes are recorded in the skill frontmatter and
> `decepticon-provenance.yaml` (see `THIRD_PARTY_NOTICES.md`).

# AWS IAM Enumeration + Privesc

## 1. Identity check
```bash
aws sts get-caller-identity
aws iam get-account-summary
```

## 2. Attached policies
```bash
aws iam list-attached-user-policies --user-name ME --output json > /tmp/attached.json
aws iam list-user-policies          --user-name ME --output json > /tmp/inline.json
aws iam list-groups-for-user        --user-name ME --output json > /tmp/groups.json
```
For each attached policy ARN:
```bash
aws iam get-policy --policy-arn ARN --query 'Policy.DefaultVersionId'
aws iam get-policy-version --policy-arn ARN --version-id VID > /tmp/policy.json
```
Then:
```
iam_policy_audit(open("/tmp/policy.json").read())
```

## 3. Check each privesc primitive
Rhino Security's canonical 21 paths — any `Allow` on these is a chain step:
1. iam:CreateAccessKey (other user)
2. iam:CreateLoginProfile
3. iam:UpdateLoginProfile
4. iam:AttachUserPolicy / iam:AttachGroupPolicy / iam:AttachRolePolicy
5. iam:PutUserPolicy / iam:PutGroupPolicy / iam:PutRolePolicy
6. iam:CreatePolicyVersion (if SetAsDefault=true)
7. iam:SetDefaultPolicyVersion
8. iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
9. iam:PassRole + ec2:RunInstances
10. iam:PassRole + ecs:RunTask / UpdateService
11. glue:CreateDevEndpoint / UpdateDevEndpoint
12. cloudformation:CreateStack with iam:PassRole
13. datapipeline:CreatePipeline
14. lambda:UpdateFunctionCode (existing function with priv role)
15. iam:AddUserToGroup
16. iam:UpdateAssumeRolePolicy
17. iam:CreateRole + sts:AssumeRole
18. codebuild:CreateProject with iam:PassRole
19. sagemaker:CreateTrainingJob with iam:PassRole
20. aws-marketplace:Subscribe (rare, but noted)
21. sts:AssumeRole (direct)

## 4. Exploration graph promotion

Record the confirmed IAM escalation path as a vulnerability fact in the
exploration graph, then link it to the affected AWS account asset with a
`grants` relationship. Use a low weight (0.3) for a direct, confirmed path
and cite the supporting credentials and API calls.

## 5. Common chains
- Dev user has `iam:PassRole` + `lambda:CreateFunction` + a Lambda role
  with admin → create malicious Lambda → assume admin
- `iam:UpdateLoginProfile` + `sts:GetFederationToken` → temporary
  console access as another user
