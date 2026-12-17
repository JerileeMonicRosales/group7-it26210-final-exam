pipeline {
    agent any
    options { timeout(time: 10, unit: 'MINUTES') }
    // The lab VM has no public address, so GitHub cannot call Jenkins.
    // Jenkins checks GitHub every minute instead.
    triggers { pollSCM('* * * * *') }

    stages {
        stage('Install') {
            steps {
                sh '''
                    python3 -m venv .venv
                    .venv/bin/pip install --quiet -r requirements.txt
                '''
            }
        }
        stage('Validate YANG') {
            steps { sh '.venv/bin/pyang yang/g7-network-baseline.yang' }
        }
        stage('Unit tests') {
            steps { sh '.venv/bin/python -m pytest -v --junitxml=test-results/results.xml' }
        }
        stage('Smoke audit') {
            // The drifted simulator must make the auditor exit with 1 (discrepancies found).
            steps {
                sh '''
                    .venv/bin/python router_simulator.py & SIM=$!
                    trap "kill $SIM" EXIT
                    sleep 3
                    CODE=0
                    DEVICE_HOST=127.0.0.1 DEVICE_PORT=8300 DEVICE_USER=cisco DEVICE_PASS=cisco123! .venv/bin/python auditor.py --no-alert || CODE=$?
                    test "$CODE" -eq 1
                '''
            }
        }
    }
    post {
        always {
            junit allowEmptyResults: true, testResults: 'test-results/*.xml'
            archiveArtifacts allowEmptyArchive: true, artifacts: 'reports/*.json'
        }
    }
}

