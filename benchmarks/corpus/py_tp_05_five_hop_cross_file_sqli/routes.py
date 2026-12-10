import ctrl
def api_account(cursor, request):
    return ctrl.handle_get(cursor, request.args.get('id'))
