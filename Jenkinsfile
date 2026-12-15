// Works on Windows (bat) and Linux/Mac (sh). Needs Python on the PATH of the user running Jenkins.
def run(cmd) { if (isUnix()) { sh cmd } else { bat cmd } }

pipeline {
  agent any
  triggers { pollSCM('H/2 * * * *') }   // Jenkins checks GitHub every ~2 min and builds on new commits
  stages {
    stage('Install') { steps { script { run('python -m pip install -r requirements.txt') } } }
    stage('Unit tests') { steps { script { run('python -m pytest -v') } } }
  }
  post {
    always {
      withCredentials([string(credentialsId: 'webex-token', variable: 'WEBEX_TOKEN'),
                       string(credentialsId: 'webex-room', variable: 'WEBEX_ROOM_ID')]) {
        script { run("python notify_webex.py \"Build #${env.BUILD_NUMBER} ${currentBuild.currentResult} on ${env.JOB_NAME}\"") }
      }
    }
  }
}
