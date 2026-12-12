// Select the JSON-RPC reply from a finite HTTP JSON or SSE response.
export function listingReply(text, id) {
  let messages;
  try {
    messages = [JSON.parse(text)];
  } catch {
    messages = text.replace(/\r\n?/g, '\n').split('\n\n').flatMap((event) => {
      const data = event.split('\n').filter((line) => line === 'data' || line.startsWith('data:'))
        .map((line) => line.slice(5).replace(/^ /, '')).join('\n');
      return data.trim() ? [JSON.parse(data)] : [];
    });
  }
  const replies = messages.filter((message) => message?.id === id);
  const reply = replies[0];
  if (replies.length !== 1 || reply.jsonrpc !== '2.0' || Object.hasOwn(reply, 'method')
      || Object.hasOwn(reply, 'result') === Object.hasOwn(reply, 'error')) {
    throw new Error(`expected one JSON-RPC reply for request ${id}`);
  }
  return reply;
}
