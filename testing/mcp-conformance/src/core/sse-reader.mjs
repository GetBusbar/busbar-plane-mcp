// One SSE event joins all of its data fields. CR, LF and CRLF are line separators, including
// a CRLF split between two transport chunks. UTF-8 is decoded before this incremental parser.
export function createSseReader(deliver) {
  let pending = '', data = [], delivered = 0;
  const line = (value) => {
    if (value === '') {
      const payload = data.join('\n');
      if (payload.trim() !== '' && deliver(payload)) delivered += 1;
      data = [];
    } else if (value === 'data') data.push('');
    else if (value.startsWith('data:')) data.push(value.slice(value[5] === ' ' ? 6 : 5));
  };
  return (chunk, final = false) => {
    pending += chunk;
    for (;;) {
      const at = pending.search(/[\r\n]/);
      if (at < 0 || (!final && pending[at] === '\r' && at + 1 === pending.length)) break;
      const width = pending[at] === '\r' && pending[at + 1] === '\n' ? 2 : 1;
      line(pending.slice(0, at));
      pending = pending.slice(at + width);
    }
    if (final) {
      if (pending !== '') line(pending);
      if (data.length) throw new Error('SSE stream ended before its event separator');
    }
    return delivered;
  };
}
