import { fetchMedia } from '../../../../lib/meta';
export async function GET(req: Request, { params }: { params: Promise<{ mediaId: string }> }) {
  const { mediaId } = await params;
  return fetchMedia(mediaId, process.env.TOKEN!);
}
