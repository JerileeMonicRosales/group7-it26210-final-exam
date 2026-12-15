"""Post a CI/CD status line to Webex. Used by the Jenkinsfile. Never fails the build."""
import sys
import auditor as A

ok, detail = A.send_webex_alert("**CI/CD:** " + " ".join(sys.argv[1:]))
print("Webex notify:", detail)
sys.exit(0)
