import { semanticValues as V } from 'necoherence';

export function canonicalExact(value: V.ExactJson): unknown {
  switch (value.tag) {
    case 'Null': return { kind: 'null' };
    case 'Bool': return { kind: 'boolean', value: value.value };
    case 'Integer': return { kind: 'integer', value: value.value };
    case 'Decimal': return { kind: 'decimal', value: value.text };
    case 'String': return { kind: 'string', value: value.value };
    case 'Array': return { kind: 'array', value: value.items.map(canonicalExact) };
    case 'Object': return { kind: 'object', value: value.members.map(member => ({ key: member.key, value: canonicalExact(member.value) })) };
  }
}
