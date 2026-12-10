export async function GET(req: Request, { params }: { params: Promise<{ mediaId: string }> }) {
  const { mediaId } = await params;
  const url = `https://graph.facebook.com/v21.0/${encodeURIComponent(mediaId)}`;
  const parsed = new URL(url);
  if (parsed.hostname !== 'graph.facebook.com') throw new Error('blocked');
  return fetch(url, { headers: { Authorization: `Bearer ${token}` } });
}
