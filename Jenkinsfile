// ============================================================
// IAM Compliance Automation - Scripted Jenkinsfile
// ============================================================
// Code lives directly on Jenkins server at PROJECT_DIR.
// No SCM/Git required.
// Schedule: Daily at 8:00 AM UTC
// ============================================================

// ── Change this to wherever you place the code on your server ──
def PROJECT_DIR = "/opt/iam-compliance"

properties([
    pipelineTriggers([cron('0 8 * * *')]),
    parameters([
        booleanParam(
            name: 'DRY_RUN',
            defaultValue: false,
            description: 'Run in dry-run mode (no emails, no key changes, no state updates)'
        )
    ])
])

node {
    def pythonCmd = "${PROJECT_DIR}/venv/bin/python3"

    try {
        stage('Validate Code Exists') {
            sh """
                if [ ! -f ${PROJECT_DIR}/src/iam_compliance.py ]; then
                    echo "ERROR: Code not found at ${PROJECT_DIR}/"
                    echo "Expected files:"
                    echo "  ${PROJECT_DIR}/config.yaml"
                    echo "  ${PROJECT_DIR}/src/iam_compliance.py"
                    echo "  ${PROJECT_DIR}/src/tag_users.py"
                    echo "  ${PROJECT_DIR}/templates/email_templates.py"
                    exit 1
                fi
                if [ ! -f ${PROJECT_DIR}/venv/bin/python3 ]; then
                    echo "ERROR: venv not found at ${PROJECT_DIR}/venv/"
                    echo "Create it with: python3 -m venv ${PROJECT_DIR}/venv && ${PROJECT_DIR}/venv/bin/pip install -r ${PROJECT_DIR}/requirements.txt"
                    exit 1
                fi
                echo "Code found at ${PROJECT_DIR}/"
                ls -la ${PROJECT_DIR}/
            """
        }

        stage('Verify Dependencies') {
            sh """
                ${pythonCmd} -c "import boto3, pandas, yaml; print('All dependencies OK')"
            """
        }

        stage('Validate Config') {
            sh """
                cd ${PROJECT_DIR}
                ${pythonCmd} -c "
import yaml, sys
with open('config.yaml') as f:
    c = yaml.safe_load(f)
checks = [
    ('aws.region', c.get('aws',{}).get('region')),
    ('s3.bucket', c.get('s3',{}).get('bucket')),
    ('ses.sender_email', c.get('ses',{}).get('sender_email')),
]
failed = [k for k, v in checks if not v or 'your-' in str(v)]
if failed:
    print(f'ERROR: Missing or placeholder config: {failed}')
    sys.exit(1)
print('Config OK')
print(f'  Region:     {c[\"aws\"][\"region\"]}')
print(f'  S3 Bucket:  {c[\"s3\"][\"bucket\"]}')
print(f'  SES Sender: {c[\"ses\"][\"sender_email\"]}')
"
            """
        }

        stage('Run Compliance Check') {
            def dryRunFlag = params.DRY_RUN ? '--dry-run' : ''
            sh """
                cd ${PROJECT_DIR}
                export PYTHONPATH=${PROJECT_DIR}
                ${pythonCmd} src/iam_compliance.py \
                    --config config.yaml \
                    ${dryRunFlag} \
                    2>&1 | tee /tmp/iam_compliance_output.log
            """
        }

        stage('Archive Log') {
            sh "cp /tmp/iam_compliance_output.log ${env.WORKSPACE}/compliance_output.log || true"
            archiveArtifacts artifacts: 'compliance_output.log', allowEmptyArchive: true
        }

    } catch (Exception e) {
        currentBuild.result = 'FAILURE'
        echo "IAM Compliance check failed: ${e.getMessage()}"

        // Uncomment to alert on pipeline failure:
        // mail to: 'ott-infra-msp-senior-team@tothenew.com',
        //      subject: "FAILED: IAM Compliance Jenkins Job #${env.BUILD_NUMBER}",
        //      body: "Error: ${e.getMessage()}\nConsole: ${env.BUILD_URL}console"

        throw e
    }
}
