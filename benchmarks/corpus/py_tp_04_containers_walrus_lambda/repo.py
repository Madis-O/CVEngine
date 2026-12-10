def search(cursor, request):
    bag = {'term': request.args.get('q'), 'limit': '10'}
    arr = []
    arr.append(bag['term'])
    _, dirty = 'safe', arr[0]
    if (val := dirty.strip()):
        mk = lambda s: f"SELECT * FROM items WHERE name = '{s}'"
        return cursor.execute(mk(val))
