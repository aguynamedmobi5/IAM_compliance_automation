"""
Email templates for IAM Compliance Automation.

5-Stage escalation templates:
  Stage 1: First notification (context-specific remediation)
  Stage 2: Reminder nudge
  Stage 3: New credentials created (CSV attached separately)
  Stage 4: Warning — old key will be disabled in N days
  Stage 5: Enforcement — old key disabled notification
  + Credentials CSV email (private, no CC)
  + Inactive user reminder
  + MFA notification
"""


def _base_html(content):
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 640px; margin: 0 auto; padding: 20px;">
{content}
<p style="margin-top: 30px;">
    Regards,<br>
    <strong>MSP Team</strong>
</p>
</body>
</html>"""


def _friendly_type(vtype):
    return {
        "access_key_rotation": "Access Key 1 Rotation",
        "access_key_2_stale": "Access Key 2 Stale",
        "password_age": "Password Age",
        "inactive_user": "Inactive Account",
        "mfa_not_enabled": "MFA Not Enabled",
    }.get(vtype, vtype)


ACCESS_KEY_TYPES = {"access_key_rotation", "access_key_2_stale"}
PASSWORD_TYPES = {"password_age"}
MFA_TYPES = {"mfa_not_enabled"}
INACTIVE_TYPES = {"inactive_user"}


def _get_remediation_steps(violations):
    steps = []
    vtypes = {v["type"] if isinstance(v, dict) else v for v in violations}

    if vtypes & ACCESS_KEY_TYPES:
        steps.append(
            "<li><strong>Rotate Access Keys:</strong> Go to IAM &rarr; Users &rarr; "
            "Your User &rarr; Security credentials. Create a new access key, update "
            "your applications and scripts, then deactivate the old key.</li>"
        )
    if vtypes & PASSWORD_TYPES:
        steps.append(
            "<li><strong>Change Password:</strong> Log into the AWS Console and change "
            "your password under IAM &rarr; Users &rarr; Security credentials.</li>"
        )
    if vtypes & MFA_TYPES:
        steps.append(
            "<li><strong>Enable MFA:</strong> Go to IAM &rarr; Users &rarr; Security "
            "credentials &rarr; Assign MFA device. Set up virtual MFA or a hardware key.</li>"
        )
    if vtypes & INACTIVE_TYPES:
        steps.append(
            "<li><strong>Console Login Required:</strong> Log into the AWS Console to "
            "confirm your account is still active. Inactive accounts may be flagged "
            "for review by the security team.</li>"
        )

    return "\n        ".join(steps)


def _violations_table(violations):
    rows = ""
    for v in violations:
        rows += f"""
        <tr>
            <td style="padding: 8px; border: 1px solid #ddd;">{_friendly_type(v['type'])}</td>
            <td style="padding: 8px; border: 1px solid #ddd;">{v['detail']}</td>
        </tr>"""
    return f"""
    <table style="border-collapse: collapse; width: 100%; margin: 15px 0;">
        <tr style="background: #f8f9fa;">
            <th style="padding: 8px; border: 1px solid #ddd; text-align: left;">Issue</th>
            <th style="padding: 8px; border: 1px solid #ddd; text-align: left;">Details</th>
        </tr>
        {rows}
    </table>"""


# ==============================================================
# Stage 1: First Notification
# ==============================================================

def render_stage1_notification(username, violations, config):
    esc = config["escalation"]
    remediation = _get_remediation_steps(violations)
    table = _violations_table(violations)

    # Build context-specific escalation timeline
    vtypes = {v["type"] for v in violations}
    has_key_violations = bool(vtypes & ACCESS_KEY_TYPES)
    has_password_only = bool(vtypes & PASSWORD_TYPES) and not has_key_violations

    # Password-only: no escalation timeline box, just polite message
    if has_password_only:
        html = _base_html(f"""
    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #856404;">Action Required: IAM Compliance</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>
    <p>Our automated compliance check found the following issues with your IAM account:</p>

    {table}

    <h3>What You Need To Do</h3>
    <ul>
        {remediation}
    </ul>

    <p>Kindly change the password at the earliest to align with the compliance requirements.</p>
    """)
        return html

    # Key violations (with or without password): show escalation timeline
    timeline_items = [
        f"&bull; A reminder will be sent in <strong>{esc['stage_2_followup_days']} days</strong> if not resolved."
    ]
    if has_key_violations:
        timeline_items.append(
            f"&bull; New access keys will be auto-generated after <strong>{esc['stage_3_new_keys_days']} days</strong>."
        )
        timeline_items.append(
            f"&bull; Old keys will be <strong>disabled</strong> after <strong>{esc['stage_5_disable_days']} days</strong>."
        )
    timeline_html = "<br>\n        ".join(timeline_items)

    html = _base_html(f"""
    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #856404;">Action Required: IAM Compliance</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>
    <p>Our automated compliance check found the following issues with your IAM account:</p>

    {table}

    <h3>What You Need To Do</h3>
    <ul>
        {remediation}
    </ul>

    <div style="background: #f8d7da; border-left: 4px solid #dc3545; padding: 10px; margin: 15px 0;">
        <strong>Escalation Timeline:</strong><br>
        {timeline_html}
    </div>

    <p>Please address these issues at your earliest convenience.</p>
    """)
    return html


# ==============================================================
# Stage 2: Reminder Nudge
# ==============================================================

def render_stage2_reminder(username, violations, config):
    esc = config["escalation"]
    days_to_keys = esc["stage_3_new_keys_days"] - esc["stage_2_followup_days"]
    remediation = _get_remediation_steps(violations)
    table = _violations_table(violations)

    vtypes = {v["type"] for v in violations}
    has_key_violations = bool(vtypes & ACCESS_KEY_TYPES)
    has_password_only = bool(vtypes & PASSWORD_TYPES) and not has_key_violations

    # Password-only: polite message, no "what happens next" box
    if has_password_only:
        html = _base_html(f"""
    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #856404;">Reminder: IAM Compliance Issues Unresolved</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>
    <p>This is a reminder that the following compliance issues reported earlier have
       <strong>not been resolved</strong>:</p>

    {table}

    <h3>What You Need To Do</h3>
    <ul>
        {remediation}
    </ul>

    <p>Kindly change the password at the earliest to align with the compliance requirements.</p>
    """)
        return html

    # Key violations (with or without password): show "what happens next"
    next_steps = []
    if has_key_violations:
        next_steps.append(
            f"&bull; If not resolved in <strong>{days_to_keys} days</strong>, new access keys "
            "will be auto-generated and sent to you.<br>"
            "&bull; Old keys will eventually be <strong>disabled</strong>."
        )
    if not next_steps:
        next_steps.append(
            "&bull; This issue will be escalated if not resolved soon."
        )
    next_steps_html = "<br>".join(next_steps)

    html = _base_html(f"""
    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #856404;">Reminder: IAM Compliance Issues Unresolved</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>
    <p>This is a reminder that the following compliance issues reported earlier have
       <strong>not been resolved</strong>:</p>

    {table}

    <h3>What You Need To Do</h3>
    <ul>
        {remediation}
    </ul>

    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; margin: 15px 0;">
        <strong>What happens next:</strong><br>
        {next_steps_html}
        <br>Please act now to avoid disruption.
    </div>
    """)
    return html


# ==============================================================
# Stage 3: New Keys Created (CSV sent separately)
# ==============================================================

def render_stage3_new_keys_notification(username, new_key_id, config):
    """Notification that new keys were created. CSV is attached separately."""
    esc = config["escalation"]
    days_to_disable = esc["stage_5_disable_days"] - esc["stage_3_new_keys_days"]

    html = _base_html(f"""
    <div style="background: #d4edda; border-left: 4px solid #28a745; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #155724;">New IAM Access Keys Generated</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>Due to unresolved compliance issues, new IAM access keys have been generated for your account.
       Your new credentials have been sent to you in a <strong>separate confidential email</strong>
       with the keys attached as a CSV file.</p>

    <table style="border-collapse: collapse; width: 100%; margin: 15px 0;">
        <tr style="background: #f8f9fa;">
            <th style="padding: 8px; border: 1px solid #ddd; text-align: left;">Action</th>
            <th style="padding: 8px; border: 1px solid #ddd; text-align: left;">Details</th>
        </tr>
        <tr>
            <td style="padding: 8px; border: 1px solid #ddd; color: #28a745;"><strong>New Key Created</strong></td>
            <td style="padding: 8px; border: 1px solid #ddd; font-family: monospace;">{new_key_id}</td>
        </tr>
    </table>

    <div style="background: #e8f4fd; border-left: 4px solid #2196F3; padding: 10px; margin: 15px 0;">
        <strong>Action Required:</strong>
        <ul>
            <li>Check your email for the <strong>confidential credentials CSV</strong> (sent privately to you only).</li>
            <li>Update all your applications and scripts with the new keys.</li>
            <li>Your old access key is still active but will be <strong>disabled in {days_to_disable} days</strong>.
                Please rotate at the earliest.</li>
        </ul>
    </div>
    """)
    return html


def render_stage3_credentials_csv_email(username):
    """Private email with CSV attached. Sent ONLY to user, no CC."""
    html = _base_html(f"""
    <div style="background: #d4edda; border-left: 4px solid #28a745; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #155724;">Your New IAM Credentials (Confidential)</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>Please find your new IAM access key credentials in the <strong>attached CSV file</strong>.</p>

    <div style="background: #f8d7da; border-left: 4px solid #dc3545; padding: 10px; margin: 15px 0;">
        <strong>IMPORTANT:</strong>
        <ul>
            <li>Download and store the attached CSV in a <strong>secure location</strong> immediately.</li>
            <li>Do <strong>NOT</strong> forward this email or share the credentials with anyone.</li>
            <li>Do <strong>NOT</strong> commit these keys to source code or version control.</li>
            <li>Update all your applications with the new keys as soon as possible.</li>
            <li>Delete this email after saving the credentials securely.</li>
        </ul>
    </div>

    <p>A separate tracking email (with the MSP team in CC) has been sent for visibility.
       That email does <strong>not</strong> contain your credentials.</p>
    """)
    return html


def render_stage3_skip_max_keys(username, config):
    """When user already has 2 keys and we can't create a new one."""
    html = _base_html(f"""
    <div style="background: #f8d7da; border-left: 4px solid #dc3545; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #721c24;">Unable to Auto-Generate Keys: {username}</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>Our compliance automation attempted to generate new access keys for your account,
       but <strong>you already have the maximum of 2 access keys</strong>.</p>

    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; margin: 15px 0;">
        <strong>Action Required:</strong>
        <ul>
            <li>Go to IAM &rarr; Users &rarr; Your User &rarr; Security credentials.</li>
            <li>Identify which access key is no longer in use.</li>
            <li>Deactivate and delete the unused key.</li>
            <li>Create a new key and update your applications.</li>
        </ul>
    </div>

    <p>If you do not resolve this, your old non-compliant key will be <strong>disabled</strong>
       on the enforcement date.</p>
    """)
    return html


# ==============================================================
# Stage 4: Warning — old key will be disabled
# ==============================================================

def render_stage4_warning(username, old_key_id, config):
    esc = config["escalation"]
    days_left = esc["stage_5_disable_days"] - esc["stage_4_warning_days"]

    day_word = "day" if days_left == 1 else "days"

    html = _base_html(f"""
    <div style="background: #f8d7da; border-left: 4px solid #dc3545; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #721c24;">Important: Scheduled Access Key Deactivation in {days_left} {day_word}</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>We hope this message finds you well. As part of our ongoing security compliance process,
       we would like to bring to your attention that the following access key has not yet been
       rotated and is scheduled for <strong>automatic deactivation in {days_left} {day_word}</strong>.</p>

    <table style="border-collapse: collapse; width: 100%; margin: 15px 0;">
        <tr style="background: #f8f9fa;">
            <th style="padding: 8px; border: 1px solid #ddd; text-align: left;">Key Scheduled for Deactivation</th>
            <th style="padding: 8px; border: 1px solid #ddd; text-align: left;">Key ID</th>
        </tr>
        <tr>
            <td style="padding: 8px; border: 1px solid #ddd; color: #dc3545;"><strong>Old Key</strong></td>
            <td style="padding: 8px; border: 1px solid #ddd; font-family: monospace;">{old_key_id}</td>
        </tr>
    </table>

    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; margin: 15px 0;">
        <strong>We kindly request you to:</strong>
        <ul>
            <li>Update all your applications and scripts to use the new access key
                (shared with you earlier via a separate confidential email).</li>
            <li>Ensure the old key (<code>{old_key_id}</code>) is no longer in use in any of your services.</li>
        </ul>
    </div>

    <p>Once the deactivation takes effect, any application still relying on the old key
       will no longer be able to authenticate. We recommend completing the transition
       at your earliest convenience to avoid any service disruption.</p>

    <p>Should you need any assistance or have any concerns, please do not hesitate to
       reach out to the infrastructure team.</p>
    """)
    return html


# ==============================================================
# Stage 5: Enforcement — key disabled notification
# ==============================================================

def render_stage5_disabled(username, disabled_key_id):
    html = _base_html(f"""
    <div style="background: #f8d7da; border-left: 4px solid #dc3545; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #721c24;">Access Key Disabled: {username}</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>Due to unresolved compliance issues, the following access key has been
       <strong>automatically disabled</strong>:</p>

    <table style="border-collapse: collapse; width: 100%; margin: 15px 0;">
        <tr>
            <td style="padding: 8px; border: 1px solid #ddd; color: #dc3545;"><strong>Disabled Key</strong></td>
            <td style="padding: 8px; border: 1px solid #ddd; font-family: monospace;">{disabled_key_id}</td>
        </tr>
    </table>

    <p>If you received new credentials earlier, please ensure all your applications are
       updated to use the new keys. The disabled key will remain in your account but
       <strong>cannot be used</strong> until manually re-enabled.</p>

    <p>If you need assistance, contact the infrastructure team.</p>
    """)
    return html


# ==============================================================
# Daily Countdown Warning (between Stage 4 and Stage 5)
# ==============================================================

def render_countdown_warning(username, key_id, days_remaining):
    urgency_color = "#dc3545" if days_remaining <= 2 else "#e67e22" if days_remaining <= 3 else "#ffc107"
    urgency_bg = "#f8d7da" if days_remaining <= 2 else "#fef3e2" if days_remaining <= 3 else "#fff3cd"

    day_word = "day" if days_remaining == 1 else "days"

    html = _base_html(f"""
    <div style="background: {urgency_bg}; border-left: 4px solid {urgency_color}; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #721c24;">&#9200; {days_remaining} {day_word} remaining: Access Key Will Be Disabled</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>This is a daily reminder that your old access key will be
       <strong>automatically disabled in {days_remaining} {day_word}</strong>.</p>

    <table style="border-collapse: collapse; width: 100%; margin: 15px 0;">
        <tr>
            <td style="padding: 8px; border: 1px solid #ddd; color: #dc3545;"><strong>Key to be Disabled</strong></td>
            <td style="padding: 8px; border: 1px solid #ddd; font-family: monospace;">{key_id}</td>
        </tr>
    </table>

    <div style="background: {urgency_bg}; padding: 12px; border-radius: 5px; margin: 15px 0;">
        <strong>Please ensure:</strong>
        <ul>
            <li>All your applications are updated to use the <strong>new access key</strong>
                (sent to you earlier as a CSV attachment).</li>
            <li>The old key (<code>{key_id}</code>) is <strong>no longer in use</strong> anywhere.</li>
        </ul>
        <p style="margin: 10px 0 0; font-weight: bold;">
            After {days_remaining} {day_word}, this key will be disabled and any application
            still using it will <strong>stop working</strong>.
        </p>
    </div>
    """)
    return html


# ==============================================================
# Inactive User Reminder
# ==============================================================

def render_inactive_reminder(username, days_since_login, threshold):
    html = _base_html(f"""
    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #856404;">Console Login Required: {username}</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>Our records show you have not logged into the AWS Console for
       <strong>{days_since_login} days</strong> (threshold: {threshold} days).</p>

    <p>Please log into the console at your earliest convenience to confirm your account
       is still active. Inactive accounts may be flagged for review and potential deactivation
       by the security team.</p>
    """)
    return html


# ==============================================================
# MFA Notification
# ==============================================================

def render_mfa_notification(username):
    html = _base_html(f"""
    <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin-bottom: 20px;">
        <h2 style="margin: 0; color: #856404;">Action Required: Enable MFA on Your Account</h2>
    </div>

    <p>Hello <strong>{username}</strong>,</p>

    <p>Your IAM account has console access enabled but <strong>Multi-Factor Authentication (MFA)
       is not set up</strong>. This is a security requirement.</p>

    <h3>How to Enable MFA</h3>
    <ol>
        <li>Log into the AWS Console</li>
        <li>Go to IAM &rarr; Users &rarr; Your User &rarr; Security credentials</li>
        <li>Click <strong>Assign MFA device</strong></li>
        <li>Choose Virtual MFA (Google Authenticator / Authy) or a hardware key</li>
        <li>Follow the on-screen instructions to complete setup</li>
    </ol>

    <p>Please enable MFA as soon as possible. Accounts without MFA may be subject to
       access restrictions.</p>
    """)
    return html
