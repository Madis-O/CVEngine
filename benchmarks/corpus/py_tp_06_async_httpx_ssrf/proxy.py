import httpx
async def fetch_preview(request):
    target = request.args.get('url')
    async with httpx.AsyncClient() as client:
        return await client.get(target)
