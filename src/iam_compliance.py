#!/usr/bin/env python3
"""
IAM Compliance Automation - Main Engine

5-Stage escalation:
  Stage 1 (Day 0):  Notification email
  Stage 2 (Day 3):  Reminder nudge
  Stage 3 (Day 7):  New keys created + CSV attached (old keys NOT touched)
  Stage 4 (Day 10): Warning — old key will be disabled in N days
  Stage 5 (Day 14): Old key DISABLED (never deleted)

Rules:
  - All emails CC the MSP team EXCEPT credentials CSV (private to user only)
  - Credentials sent as CSV attachment, never in email body
  - Credentials CSV also saved to S3 as backup
  - Old keys are NEVER deleted, only disabled
  - If user has 2 keys already, skip creation and warn
  - MFA: notification email (no auto-fix)
  - Inactive user: reminder + one follow-up, then escalate to manual
  - Inline policies: no email, report only

Usage:
    python iam_compliance.py --config config.yaml [--dry-run]
"""

import argparse
import csv
import io
import json
import logging
import sys
import time
import base64
from datetime import datetime, timezone, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

import boto3
import yaml
from botocore.exceptions import ClientError

logger = logging.getLogger("iam-compliance")


# ============================================================
# Configuration
# ============================================================

def load_config(config_path: str) -> dict:
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)
    required = [("aws", "region"), ("s3", "bucket"), ("s3", "state_key"), ("ses", "sender_email")]
    for section, key in required:
        if not config.get(section, {}).get(key):
            raise ValueError(f"Missing required config: {section}.{key}")
    return config


# ============================================================
# AWS Clients
# ============================================================

class AWSClients:
    def __init__(self, region: str):
        self.region = region
        self._iam = None
        self._s3 = None
        self._ses = None

    @property
    def iam(self):
        if not self._iam:
            self._iam = boto3.client("iam", region_name=self.region)
        return self._iam

    @property
    def s3(self):
        if not self._s3:
            self._s3 = boto3.client("s3", region_name=self.region)
        return self._s3

    @property
    def ses(self):
        if not self._ses:
            self._ses = boto3.client("ses", region_name=self.region)
        return self._ses


# ============================================================
# S3 State Management
# ============================================================

def load_state(clients, config):
    bucket = config["s3"]["bucket"]
    key = config["s3"]["state_key"]
    try:
        resp = clients.s3.get_object(Bucket=bucket, Key=key)
        return json.loads(resp["Body"].read().decode("utf-8"))
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchKey":
            logger.info("No existing state in S3 - starting fresh.")
            return {"last_run": None, "users": {}}
        raise


def save_state(clients, config, state):
    bucket = config["s3"]["bucket"]
    key = config["s3"]["state_key"]
    state["last_run"] = datetime.now(timezone.utc).isoformat()
    clients.s3.put_object(
        Bucket=bucket, Key=key,
        Body=json.dumps(state, indent=2, default=str),
        ContentType="application/json", ServerSideEncryption="AES256",
    )
    logger.info(f"State saved to s3://{bucket}/{key}")


# ============================================================
# IAM Data Collection
# ============================================================

def generate_credential_report(clients):
    for attempt in range(10):
        try:
            resp = clients.iam.generate_credential_report()
            if resp["State"] == "COMPLETE":
                break
        except ClientError as e:
            if e.response["Error"]["Code"] != "ReportInProgress":
                raise
        logger.debug(f"Credential report generating... attempt {attempt + 1}")
        time.sleep(3)
    else:
        raise RuntimeError("Credential report generation timed out")

    resp = clients.iam.get_credential_report()
    content = resp["Content"].decode("utf-8")
    return list(csv.DictReader(io.StringIO(content)))


def get_user_tags(clients, username):
    try:
        resp = clients.iam.list_user_tags(UserName=username)
        return {tag["Key"]: tag["Value"] for tag in resp["Tags"]}
    except ClientError:
        return {}


def get_access_keys(clients, username):
    try:
        resp = clients.iam.list_access_keys(UserName=username)
        return resp["AccessKeyMetadata"]
    except ClientError:
        return []


def get_inline_policies(clients, username):
    try:
        resp = clients.iam.list_user_policies(UserName=username)
        return resp.get("PolicyNames", [])
    except ClientError:
        return []


def parse_aws_date(date_str):
    if not date_str or date_str.strip() in ("N/A", "not_supported", "no_information"):
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S+00:00", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(date_str.strip(), fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


# ============================================================
# Compliance Evaluation
# ============================================================

def evaluate_user(cred_row, access_keys, inline_policies, config, now):
    violations = []
    t = config["thresholds"]
    features = config.get("features", {})

    # MFA Check
    if features.get("check_mfa", True):
        pw_enabled = cred_row.get("password_enabled", "false").strip().lower()
        mfa_active = cred_row.get("mfa_active", "false").strip().lower()
        if pw_enabled == "true" and mfa_active != "true":
            violations.append({"type": "mfa_not_enabled", "detail": "MFA not enabled but console login is active", "key_id": None, "days_overdue": 0})

    # Inactive User
    last_used = parse_aws_date(cred_row.get("password_last_used", "N/A"))
    if last_used:
        threshold = t.get("user_last_login_days", 75)
        days_since = (now - last_used).days
        if days_since >= threshold:
            violations.append({"type": "inactive_user", "detail": f"User last login {days_since} days ago (threshold: {threshold})", "key_id": None, "days_overdue": days_since - threshold})

    # Password Age
    pw_changed = parse_aws_date(cred_row.get("password_last_changed", "N/A"))
    if pw_changed:
        threshold = t.get("password_changed_days", 75)
        days_since = (now - pw_changed).days
        if days_since >= threshold:
            violations.append({"type": "password_age", "detail": f"Password changed {days_since} days ago (threshold: {threshold})", "key_id": None, "days_overdue": days_since - threshold})

    # Access Key 1 Rotation
    key1_rotated = parse_aws_date(cred_row.get("access_key_1_last_rotated", "N/A"))
    if key1_rotated:
        threshold = t.get("access_key_1_last_rotated_days", 75)
        days_since = (now - key1_rotated).days
        if days_since >= threshold:
            key1_id = None
            for k in access_keys:
                if k["Status"] == "Active":
                    key1_id = k["AccessKeyId"]
                    break
            violations.append({"type": "access_key_rotation", "detail": f"Access key 1 last rotated {days_since} days ago (threshold: {threshold})", "key_id": key1_id, "days_overdue": days_since - threshold})

    # Access Key 2 Stale
    key2_active = cred_row.get("access_key_2_active", "false").strip().lower()
    if key2_active == "true":
        key2_used = parse_aws_date(cred_row.get("access_key_2_last_used_date", "N/A"))
        if key2_used:
            threshold = t.get("access_key_2_last_used_days", 15)
            days_since = (now - key2_used).days
            if days_since >= threshold:
                key2_id = None
                active_keys = [k for k in access_keys if k["Status"] == "Active"]
                if len(active_keys) >= 2:
                    key2_id = active_keys[1]["AccessKeyId"]
                violations.append({"type": "access_key_2_stale", "detail": f"Access key 2 last used {days_since} days ago (threshold: {threshold})", "key_id": key2_id, "days_overdue": days_since - threshold})

    # Inline Policies
    if features.get("check_inline_policies", True) and inline_policies:
        violations.append({"type": "inline_policies", "detail": f"User has {len(inline_policies)} inline policies: {', '.join(inline_policies)}", "key_id": None, "days_overdue": 0})

    return violations


# ============================================================
# Enforcement Actions
# ============================================================

KEY_VIOLATION_TYPES = {"access_key_rotation", "access_key_2_stale"}
# Types that get the full 5-stage escalation
ESCALATABLE_TYPES = {"access_key_rotation", "access_key_2_stale", "password_age"}
# Types with limited escalation (reminder + follow-up only)
LIMITED_ESCALATION_TYPES = {"inactive_user", "mfa_not_enabled"}
# Types with no email at all
SILENT_TYPES = {"inline_policies"}


def create_new_access_key(clients, username):
    try:
        resp = clients.iam.create_access_key(UserName=username)
        key = resp["AccessKey"]
        logger.info(f"Created new access key {key['AccessKeyId']} for {username}")
        return {"AccessKeyId": key["AccessKeyId"], "SecretAccessKey": key["SecretAccessKey"]}
    except ClientError as e:
        logger.error(f"Failed to create access key for {username}: {e}")
        return None


def disable_access_key(clients, username, key_id):
    try:
        clients.iam.update_access_key(UserName=username, AccessKeyId=key_id, Status="Inactive")
        logger.info(f"Disabled access key {key_id} for {username}")
        return True
    except ClientError as e:
        logger.error(f"Failed to disable key {key_id} for {username}: {e}")
        return False


def count_active_keys(clients, username):
    keys = get_access_keys(clients, username)
    return len([k for k in keys if k["Status"] == "Active"])


# ============================================================
# Email Sending (threaded — follow-ups appear in same Gmail conversation)
# ============================================================

import uuid as _uuid

def _generate_message_id(domain="iam-compliance.local"):
    """Generate a unique Message-ID for email threading."""
    return f"<{_uuid.uuid4()}@{domain}>"


def send_email(clients, config, to_addresses, subject, body_html, cc_addresses=None,
               reply_to_message_id=None):
    """
    Send HTML email via SES raw email with threading support.
    If reply_to_message_id is provided, the email appears as a reply in the same thread.
    Returns the Message-ID of the sent email (for storing in state).
    """
    sender = config["ses"]["sender_email"]
    message_id = _generate_message_id()

    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to_addresses)
    msg["Message-ID"] = message_id

    if cc_addresses:
        msg["Cc"] = ", ".join(cc_addresses)

    # Threading headers — makes Gmail group emails into same conversation
    if reply_to_message_id:
        msg["In-Reply-To"] = reply_to_message_id
        msg["References"] = reply_to_message_id

    html_part = MIMEText(body_html, "html", "utf-8")
    msg.attach(html_part)

    all_recipients = list(to_addresses)
    if cc_addresses:
        all_recipients.extend(cc_addresses)

    try:
        clients.ses.send_raw_email(
            Source=sender,
            Destinations=all_recipients,
            RawMessage={"Data": msg.as_string()},
        )
        cc_info = f" (CC: {cc_addresses})" if cc_addresses else ""
        thread_info = " [thread reply]" if reply_to_message_id else " [new thread]"
        logger.info(f"Email sent to {to_addresses}{cc_info}{thread_info}: {subject}")
        return message_id
    except ClientError as e:
        logger.error(f"Failed to send email to {to_addresses}: {e}")
        return None


def send_email_with_csv_attachment(clients, config, to_email, subject, body_html,
                                    csv_content, csv_filename, reply_to_message_id=None):
    """Send HTML email with CSV attachment via SES raw email. No CC — private."""
    sender = config["ses"]["sender_email"]
    message_id = _generate_message_id()

    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to_email
    msg["Message-ID"] = message_id

    if reply_to_message_id:
        msg["In-Reply-To"] = reply_to_message_id
        msg["References"] = reply_to_message_id

    html_part = MIMEText(body_html, "html", "utf-8")
    msg.attach(html_part)

    csv_part = MIMEBase("text", "csv")
    csv_part.set_payload(csv_content.encode("utf-8"))
    encoders.encode_base64(csv_part)
    csv_part.add_header("Content-Disposition", f"attachment; filename={csv_filename}")
    msg.attach(csv_part)

    try:
        clients.ses.send_raw_email(
            Source=sender,
            Destinations=[to_email],
            RawMessage={"Data": msg.as_string()},
        )
        logger.info(f"Email with CSV sent to {to_email} [thread reply]: {subject}")
        return message_id
    except ClientError as e:
        logger.error(f"Failed to send CSV email to {to_email}: {e}")
        return None


def save_credentials_to_s3(clients, config, username, new_key):
    """Backup credentials CSV to S3 in case email delivery fails."""
    bucket = config["s3"]["bucket"]
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    s3_key = f"iam-compliance/credentials/{username}_{date_str}.csv"

    csv_content = "UserName,AccessKeyId,SecretAccessKey\n"
    csv_content += f"{username},{new_key['AccessKeyId']},{new_key['SecretAccessKey']}\n"

    try:
        clients.s3.put_object(
            Bucket=bucket, Key=s3_key, Body=csv_content,
            ContentType="text/csv", ServerSideEncryption="AES256",
        )
        logger.info(f"Credentials backup saved to s3://{bucket}/{s3_key}")
    except ClientError as e:
        logger.error(f"Failed to save credentials to S3 for {username}: {e}")


def get_admin_cc(config):
    """Get admin recipients for CC, or None if empty."""
    recipients = config["ses"].get("admin_recipients", [])
    return recipients if recipients else None


# ============================================================
# Summary Report
# ============================================================

def _friendly_type(vtype):
    return {
        "access_key_rotation": "Access Key 1 Rotation",
        "access_key_2_stale": "Access Key 2 Stale",
        "password_age": "Password Age",
        "inactive_user": "Inactive User",
        "mfa_not_enabled": "MFA Not Enabled",
        "inline_policies": "Inline Policies",
    }.get(vtype, vtype)


def build_summary_report(all_user_results, now):
    ist_offset = timedelta(hours=5, minutes=30)
    now_ist = now + ist_offset

    html = f"""
    <html><body>
        <h2>ETV IAM Security Non-Compliance Report | {now_ist.strftime('%Y-%m-%d')}</h2>
        <p>Report generated on: {now_ist.strftime('%Y-%m-%d %H:%M:%S')} IST</p>
        <table border='1' style='border-collapse: collapse; width: 100%;'>
            <tr style='background-color: #f2f2f2;'>
                <th style='padding: 8px; text-align: center;'>User</th>
                <th style='padding: 8px; text-align: center;'>Remarks</th>
                <th style='padding: 8px; text-align: center;'>Escalation Status</th>
            </tr>
    """
    has_issues = False
    for username, data in sorted(all_user_results.items()):
        violations = data.get("violations_list", [])
        if not violations:
            continue
        has_issues = True
        email = data.get("email", "No Email tag")
        user_state = data.get("state", {})

        remarks = "".join(f"<li>{v['detail']}</li>" for v in violations)
        statuses = []
        for vtype, vstate in user_state.get("violations", {}).items():
            status = vstate.get("status", "new")
            statuses.append(f"{_friendly_type(vtype)}: <strong>{status.upper()}</strong>")
        if not statuses:
            statuses = ["NEW"]

        html += f"""
            <tr>
                <td style='padding: 8px; text-align: center;'>{username}<br><small style='color: #666;'>{email}</small></td>
                <td style='padding: 8px;'><ul style='margin: 0;'>{remarks}</ul></td>
                <td style='padding: 8px;'>{"<br>".join(statuses)}</td>
            </tr>"""

    html += "</table>"
    if not has_issues:
        html += "<p style='color: green;'><strong>All IAM users are compliant.</strong></p>"
    html += "</body></html>"
    return html, has_issues


# ============================================================
# 5-Stage Escalation Orchestrator
# ============================================================

def process_user(username, cred_row, clients, config, state, now, dry_run=False):
    email_tag_key = config["tags"]["email_tag_key"]
    features = config.get("features", {})
    send_individual = features.get("send_individual_emails", True)
    esc = config["escalation"]

    tags = get_user_tags(clients, username)
    email = tags.get(email_tag_key)

    access_keys = get_access_keys(clients, username)
    inline_policies = []
    if features.get("check_inline_policies", True):
        inline_policies = get_inline_policies(clients, username)

    violations = evaluate_user(cred_row, access_keys, inline_policies, config, now)

    user_state = state.get("users", {}).get(username, {"email": email, "violations": {}})
    user_state["email"] = email

    active_types = {v["type"] for v in violations}

    # Clear resolved violations
    for vtype in list(user_state.get("violations", {}).keys()):
        if vtype not in active_types:
            logger.info(f"{username}: violation '{vtype}' resolved.")
            del user_state["violations"][vtype]

    admin_cc = get_admin_cc(config)

    for violation in violations:
        vtype = violation["type"]
        existing = user_state.get("violations", {}).get(vtype)

        # ── SILENT: inline policies — report only, no email ──
        if vtype in SILENT_TYPES:
            user_state.setdefault("violations", {})[vtype] = {
                "status": "info", "detail": violation["detail"],
            }
            continue

        # ── LIMITED ESCALATION: MFA + Inactive User ──
        if vtype in LIMITED_ESCALATION_TYPES:
            if not existing:
                logger.info(f"{username}: NEW [{vtype}] - {violation['detail']}")
                if not dry_run and send_individual and email:
                    if vtype == "mfa_not_enabled":
                        from templates.email_templates import render_mfa_notification
                        html = render_mfa_notification(username)
                        send_email(clients, config, [email],
                                   f"[Action Required] Enable MFA: {username}", html, cc_addresses=admin_cc)
                    elif vtype == "inactive_user":
                        from templates.email_templates import render_inactive_reminder
                        html = render_inactive_reminder(username, violation["detail"].split()[3], config["thresholds"]["user_last_login_days"])
                        send_email(clients, config, [email],
                                   f"[Reminder] Console Login Required: {username}", html, cc_addresses=admin_cc)

                user_state.setdefault("violations", {})[vtype] = {
                    "first_notified": now.isoformat(),
                    "followup_sent": False,
                    "status": "notified",
                    "detail": violation["detail"],
                }

            else:
                first_notified = datetime.fromisoformat(existing["first_notified"])
                days_since = (now - first_notified).days

                if days_since >= esc["stage_2_followup_days"] and not existing.get("followup_sent"):
                    logger.info(f"{username}: FOLLOW-UP [{vtype}] - {days_since} days")
                    if not dry_run and send_individual and email:
                        if vtype == "mfa_not_enabled":
                            from templates.email_templates import render_mfa_notification
                            html = render_mfa_notification(username)
                            send_email(clients, config, [email],
                                       f"[Reminder] Enable MFA: {username}", html, cc_addresses=admin_cc)
                        elif vtype == "inactive_user":
                            from templates.email_templates import render_inactive_reminder
                            html = render_inactive_reminder(username, violation["detail"].split()[3], config["thresholds"]["user_last_login_days"])
                            send_email(clients, config, [email],
                                       f"[Reminder] Console Login Required: {username}", html, cc_addresses=admin_cc)
                    existing["followup_sent"] = True
                    existing["status"] = "reminded"

                elif days_since >= esc["stage_3_new_keys_days"] and existing["status"] != "escalated":
                    logger.warning(f"{username}: {vtype} escalated to manual after {days_since} days")
                    existing["status"] = "escalated"
                    existing["escalated_at"] = now.isoformat()

            continue

        # ── FULL 5-STAGE ESCALATION: access keys + password ──
        if not existing:
            # ── STAGE 1: First notification (starts a new email thread) ──
            logger.info(f"{username}: STAGE 1 [{vtype}] - {violation['detail']}")
            thread_subject = f"[Action Required] IAM Compliance: {username}"
            thread_message_id = None
            if not dry_run and send_individual and email:
                from templates.email_templates import render_stage1_notification
                html = render_stage1_notification(username, [violation], config)
                thread_message_id = send_email(clients, config, [email],
                           thread_subject, html, cc_addresses=admin_cc)

            user_state.setdefault("violations", {})[vtype] = {
                "first_notified": now.isoformat(),
                "status": "stage1_notified",
                "detail": violation["detail"],
                "key_id": violation.get("key_id"),
                "stage2_done": False,
                "stage3_done": False,
                "stage4_done": False,
                "stage5_done": False,
                "new_key_id": None,
                "thread_message_id": thread_message_id,
                "thread_subject": thread_subject,
            }

        else:
            first_notified = datetime.fromisoformat(existing["first_notified"])
            days_since = (now - first_notified).days

            # Thread info from Stage 1 — all follow-ups reply to the original email
            thread_mid = existing.get("thread_message_id")
            thread_subj = existing.get("thread_subject", f"[Action Required] IAM Compliance: {username}")
            re_subject = f"Re: {thread_subj}"

            # ── STAGE 5: Enforcement — disable old key ──
            # Only fires if ALL previous stages are complete
            if (days_since >= esc["stage_5_disable_days"]
                    and existing.get("stage2_done")
                    and existing.get("stage3_done")
                    and existing.get("stage4_done")
                    and not existing.get("stage5_done")):
                if vtype in KEY_VIOLATION_TYPES and violation.get("key_id"):
                    key_id = violation["key_id"]
                    logger.info(f"{username}: STAGE 5 - DISABLING key {key_id} ({days_since} days)")
                    if not dry_run:
                        disable_access_key(clients, username, key_id)
                    if not dry_run and email:
                        from templates.email_templates import render_stage5_disabled
                        html = render_stage5_disabled(username, key_id)
                        send_email(clients, config, [email],
                                   re_subject, html, cc_addresses=admin_cc,
                                   reply_to_message_id=thread_mid)
                else:
                    logger.warning(f"{username}: STAGE 5 - {vtype} cannot be auto-enforced, escalating to manual")

                existing["stage5_done"] = True
                existing["status"] = "disabled"
                existing["disabled_at"] = now.isoformat()

            # ── DAILY COUNTDOWN: between Stage 4 and Stage 5 ──
            elif days_since >= esc["stage_4_warning_days"] and existing.get("stage4_done") and not existing.get("stage5_done"):
                days_remaining = esc["stage_5_disable_days"] - days_since
                if days_remaining > 0:
                    # Only send if we haven't sent a countdown for today
                    last_countdown = existing.get("last_countdown_day")
                    if last_countdown != days_since:
                        if vtype in KEY_VIOLATION_TYPES and violation.get("key_id"):
                            key_id = violation["key_id"]
                            logger.info(f"{username}: COUNTDOWN - key {key_id} will be disabled in {days_remaining} day(s)")
                            if not dry_run and send_individual and email:
                                from templates.email_templates import render_countdown_warning
                                html = render_countdown_warning(username, key_id, days_remaining)
                                send_email(clients, config, [email],
                                           re_subject, html, cc_addresses=admin_cc,
                                           reply_to_message_id=thread_mid)
                        existing["last_countdown_day"] = days_since
                        existing["status"] = f"countdown_{days_remaining}d"

            # ── STAGE 4: Warning — old key will be disabled (requires stage 3 done) ──
            elif (days_since >= esc["stage_4_warning_days"]
                    and existing.get("stage3_done")
                    and not existing.get("stage4_done")):
                if vtype in KEY_VIOLATION_TYPES and violation.get("key_id"):
                    key_id = violation["key_id"]
                    logger.info(f"{username}: STAGE 4 - WARNING key {key_id} will be disabled")
                    if not dry_run and send_individual and email:
                        from templates.email_templates import render_stage4_warning
                        html = render_stage4_warning(username, key_id, config)
                        send_email(clients, config, [email],
                                   re_subject, html, cc_addresses=admin_cc,
                                   reply_to_message_id=thread_mid)
                else:
                    logger.info(f"{username}: STAGE 4 - {vtype} warning (password/non-key)")
                    if not dry_run and send_individual and email:
                        from templates.email_templates import render_stage2_reminder
                        html = render_stage2_reminder(username, [violation], config)
                        send_email(clients, config, [email],
                                   re_subject, html, cc_addresses=admin_cc,
                                   reply_to_message_id=thread_mid)

                existing["stage4_done"] = True
                existing["status"] = "stage4_warned"

            # ── STAGE 3: Create new keys + send CSV (requires stage 2 done) ──
            elif (days_since >= esc["stage_3_new_keys_days"]
                    and existing.get("stage2_done")
                    and not existing.get("stage3_done")):
                if vtype in KEY_VIOLATION_TYPES:
                    active_count = count_active_keys(clients, username)

                    if active_count >= 2:
                        # Can't create new key — user has max 2
                        logger.warning(f"{username}: STAGE 3 - SKIP key creation (user has {active_count} active keys)")
                        if not dry_run and send_individual and email:
                            from templates.email_templates import render_stage3_skip_max_keys
                            html = render_stage3_skip_max_keys(username, config)
                            send_email(clients, config, [email],
                                       re_subject, html, cc_addresses=admin_cc,
                                       reply_to_message_id=thread_mid)
                        existing["stage3_done"] = True
                        existing["status"] = "stage3_skipped_max_keys"
                    else:
                        # Create new key
                        logger.info(f"{username}: STAGE 3 - Creating new access key")
                        new_key = None
                        if not dry_run:
                            new_key = create_new_access_key(clients, username)

                        if new_key:
                            # Save CSV to S3 as backup
                            save_credentials_to_s3(clients, config, username, new_key)

                            csv_content = "UserName,AccessKeyId,SecretAccessKey\n"
                            csv_content += f"{username},{new_key['AccessKeyId']},{new_key['SecretAccessKey']}\n"
                            csv_filename = f"{username}_access_keys.csv"

                            if email:
                                # Email 1: PRIVATE — CSV attachment, no CC
                                from templates.email_templates import render_stage3_credentials_csv_email
                                html_private = render_stage3_credentials_csv_email(username)
                                send_email_with_csv_attachment(
                                    clients, config, email,
                                    f"[Confidential] Your New IAM Access Keys: {username}",
                                    html_private, csv_content, csv_filename,
                                )

                                # Email 2: TRACKING — to user, CC MSP team, no secret
                                from templates.email_templates import render_stage3_new_keys_notification
                                html_tracking = render_stage3_new_keys_notification(username, new_key["AccessKeyId"], config)
                                send_email(clients, config, [email],
                                           re_subject, html_tracking, cc_addresses=admin_cc,
                                           reply_to_message_id=thread_mid)

                            existing["new_key_id"] = new_key["AccessKeyId"]

                        existing["stage3_done"] = True
                        existing["status"] = "stage3_keys_sent"
                else:
                    # Password age — no auto-creation, just escalate warning
                    logger.info(f"{username}: STAGE 3 - {vtype} (password manual, sending reminder)")
                    if not dry_run and send_individual and email:
                        from templates.email_templates import render_stage2_reminder
                        html = render_stage2_reminder(username, [violation], config)
                        send_email(clients, config, [email],
                                   re_subject, html, cc_addresses=admin_cc,
                                   reply_to_message_id=thread_mid)
                    existing["stage3_done"] = True
                    existing["status"] = "stage3_reminded"

            # ── STAGE 2: Reminder nudge ──
            elif days_since >= esc["stage_2_followup_days"] and not existing.get("stage2_done"):
                logger.info(f"{username}: STAGE 2 - Reminder [{vtype}] ({days_since} days)")
                if not dry_run and send_individual and email:
                    from templates.email_templates import render_stage2_reminder
                    html = render_stage2_reminder(username, [violation], config)
                    send_email(clients, config, [email],
                               re_subject, html, cc_addresses=admin_cc,
                               reply_to_message_id=thread_mid)

                existing["stage2_done"] = True
                existing["status"] = "stage2_reminded"

            else:
                logger.debug(f"{username}: [{vtype}] waiting ({days_since}d since first notice)")

    return {
        "state": user_state,
        "violations_list": violations,
        "email": email or "No Email tag",
    }


# ============================================================
# Main Runner
# ============================================================

def run_compliance_check(config, dry_run=False):
    clients = AWSClients(config["aws"]["region"])
    now = datetime.now(timezone.utc)
    excluded = set(config.get("excluded_users") or [])
    features = config.get("features", {})

    logger.info("=" * 60)
    logger.info(f"IAM Compliance Check - {now.isoformat()}")
    logger.info(f"Dry run: {dry_run}")
    logger.info("=" * 60)

    state = load_state(clients, config)

    logger.info("Generating IAM credential report...")
    cred_report = generate_credential_report(clients)
    logger.info(f"Found {len(cred_report)} users in credential report.")

    all_results = {}
    stats = {"total": 0, "checked": 0, "skipped": 0, "non_compliant": 0}

    # Clean up deleted users from state
    active_usernames = {r["user"] if r["user"] != "<root_account>" else "root" for r in cred_report}
    previous_users = set(state.get("users", {}).keys())
    for gone in previous_users - active_usernames:
        logger.info(f"Removing deleted user from state: {gone}")
        del state["users"][gone]

    for cred_row in cred_report:
        raw_username = cred_row["user"]
        stats["total"] += 1
        username = "root" if raw_username == "<root_account>" else raw_username

        if username in excluded:
            logger.debug(f"Skipping excluded user: {username}")
            stats["skipped"] += 1
            continue

        stats["checked"] += 1
        result = process_user(username, cred_row, clients, config, state, now, dry_run)
        all_results[username] = result
        state.setdefault("users", {})[username] = result["state"]

        if result["violations_list"]:
            stats["non_compliant"] += 1

    # Weekly summary report
    summary_day = config.get("reporting", {}).get("summary_day", "monday").lower()
    day_map = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4, "saturday": 5, "sunday": 6}
    is_summary_day = now.weekday() == day_map.get(summary_day, 0)

    if features.get("send_summary_report", True) and is_summary_day:
        admin_recipients = config["ses"].get("admin_recipients", [])
        if admin_recipients:
            ist_offset = timedelta(hours=5, minutes=30)
            now_ist = now + ist_offset
            report_html, _ = build_summary_report(all_results, now)
            subject = f"ETV | IAM Security Non-Compliance Report (Weekly) | {now_ist.strftime('%Y-%m-%d')}"
            if not dry_run:
                send_email(clients, config, admin_recipients, subject, report_html)
                logger.info(f"Weekly summary sent to {admin_recipients}")
            else:
                logger.info(f"[DRY RUN] Would send weekly summary to {admin_recipients}")
    elif features.get("send_summary_report", True) and not is_summary_day:
        logger.info(f"Summary report skipped (only on {summary_day.title()}s, today is {now.strftime('%A')})")

    # Save state
    if not dry_run:
        save_state(clients, config, state)
    else:
        logger.info("[DRY RUN] State NOT saved to S3.")

    logger.info("=" * 60)
    logger.info("Compliance Check Complete")
    logger.info(f"  Total users:      {stats['total']}")
    logger.info(f"  Checked:          {stats['checked']}")
    logger.info(f"  Skipped:          {stats['skipped']}")
    logger.info(f"  Non-compliant:    {stats['non_compliant']}")
    logger.info("=" * 60)
    return stats


def main():
    parser = argparse.ArgumentParser(description="IAM Compliance Automation")
    parser.add_argument("--config", required=True, help="Path to config.yaml")
    parser.add_argument("--dry-run", action="store_true", help="Evaluate only")
    args = parser.parse_args()

    config = load_config(args.config)
    log_level = config.get("logging", {}).get("level", "INFO")
    logging.basicConfig(
        level=getattr(logging, log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )

    try:
        run_compliance_check(config, dry_run=args.dry_run)
    except Exception as e:
        logger.exception(f"Compliance check failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
