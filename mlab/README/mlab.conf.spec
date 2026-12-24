[telemetry]
* Usage stats: the X-Mlab-Client header on `| mlab type=cve` requests to vuln.mlab.sh. See the README of the app.
* MLAB_TELEMETRY=0 in the environment of splunkd turns them off too.

enabled = <boolean>
* 0: the header is not sent and no iid is created.
* Default: 1

iid = <string>
* Random UUID of this installation, written by the app on first use. Not derived from the machine, user or account.
