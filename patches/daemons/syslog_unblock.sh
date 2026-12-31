#!/bin/sh
sleep 15
echo "" > /private/var/logs/syslog.txt
chmod 644 /private/var/logs/syslog.txt
chown 0:80 /private/var/logs/syslog.txt
/bin/launchctl stop com.apple.syslogd
exit 0
