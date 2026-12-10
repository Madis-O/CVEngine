import helpers
def nightly(cursor):
    helpers.query_table(cursor, 'audit_events')
    helpers.run_task('echo nightly_ok')
    helpers.fetch_ep('https://status.example.com/ok')
