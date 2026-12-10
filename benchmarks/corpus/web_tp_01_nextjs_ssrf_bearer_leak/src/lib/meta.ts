export async function fetchMedia(mediaId: string, token: string) {
  return fetch(`https://graph.facebook.com/v21.0/${mediaId}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
}
