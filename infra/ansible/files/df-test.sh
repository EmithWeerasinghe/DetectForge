#!/bin/sh
# DetectForge L08 CGI target (PLAN.md §14.2). Served by Apache mod_cgid at
# /cgi-bin/df-test.sh. It runs `id` so that, when invoked via the web service,
# a shell executes under the www-data account (auditd df_exec). The query string
# is echoed only to carry the DF-<run-id> marker into the response body; it is
# never evaluated as a command.
echo "Content-Type: text/plain"
echo ""
echo "df-test marker: ${QUERY_STRING}"
id
