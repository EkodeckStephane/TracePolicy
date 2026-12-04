"""Trusted-source, event-time coordinator for a bounded distributed laboratory.

This is an ingestion contract, not authenticated logging or clock synchronization.
Watermarks certify source sequence completeness; gaps cannot silently advance time.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import tempfile
from typing import Mapping, Sequence

from trace_policy_engine import Event, PolicyVersion, reference_eval


@dataclass(frozen=True)
class Observation:
    source: str
    source_seq: int
    trace_id: str
    policy_version: int
    event: Event

    def payload(self):
        return dict(source=self.source, source_seq=self.source_seq,
                    trace_id=self.trace_id, policy_version=self.policy_version,
                    event=asdict(self.event))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


class IngestionError(ValueError):
    pass


class JournalCoordinator:
    """Commit only complete source-certified event-time prefixes.

    All expected sources must publish a watermark, and each watermark is held
    until every declared source sequence through its fence has arrived. Policies
    are selected by an immutable event-time schedule. A late record contradicting
    a published completeness fence invalidates the run; no old decision is reused
    as a decision for a missing/late record. Full records are retained for replay.
    """
    def __init__(self, sources, policies: Mapping[int, PolicyVersion], schedule,
                 max_lateness_s=None):
        if isinstance(sources, (str, bytes)) or not isinstance(sources, Sequence):
            raise TypeError('sources must be a sequence of nonempty strings')
        source_values = tuple(sources)
        if (not source_values or any(not isinstance(s, str) or not s for s in source_values)
                or len(set(source_values)) != len(source_values)):
            raise ValueError('sources must be unique and nonempty')
        self.sources = tuple(sorted(source_values))
        if not isinstance(policies, Mapping) or not policies:
            raise TypeError('policies must be a nonempty version-to-policy mapping')
        if any(type(v) is not int or not isinstance(p, PolicyVersion) or p.version != v
               for v, p in policies.items()):
            raise ValueError('policy keys must be integer versions matching PolicyVersion.version')
        self.policies = dict(policies)
        if max_lateness_s is not None:
            if (isinstance(max_lateness_s, bool) or not isinstance(max_lateness_s, (int, float))
                    or not math.isfinite(max_lateness_s) or max_lateness_s < 0):
                raise ValueError('lateness budget must be a finite nonnegative number')
        self.max_lateness_s = max_lateness_s
        normalized = []
        try:
            for item in schedule:
                t, v = item
                if (isinstance(t, bool) or not isinstance(t, (int, float))
                        or not math.isfinite(t) or type(v) is not int):
                    raise ValueError
                normalized.append((float(t), v))
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError('schedule entries must be finite-time/integer-version pairs') from exc
        self.schedule = tuple(sorted(normalized))
        if not self.schedule or any(v not in self.policies for _, v in self.schedule):
            raise ValueError('schedule requires registered immutable policies')
        if len({t for t, _ in self.schedule}) != len(self.schedule):
            raise ValueError('policy cutovers must have distinct times')
        self.records = {}
        self.slots = {}
        self.watermarks = {s: [] for s in self.sources}
        self.closed = set()
        self.committed_ids = set()
        self.prefixes = {}
        self.decisions = []
        self.errors = []
        self.duplicates = 0
        self.cutoff = float('-inf')

    def version_at(self, ts):
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
            raise IngestionError('event time must be a finite number')
        choices = [v for t, v in self.schedule if t <= ts]
        if not choices:
            raise IngestionError('event precedes the first policy version')
        return choices[-1]

    def _fail(self, reason):
        self.errors.append(reason)
        raise IngestionError(reason)

    def record(self, observation: Observation, received_at=None):
        o = observation
        if not isinstance(o, Observation):
            self._fail('record requires an Observation')
        if (not isinstance(o.source, str) or type(o.source_seq) is not int
                or not isinstance(o.trace_id, str) or type(o.policy_version) is not int
                or not isinstance(o.event, Event)):
            self._fail('observation fields have invalid types')
        if o.source not in self.sources or o.source_seq < 1 or not o.trace_id:
            self._fail('unknown source, invalid source sequence or missing trace scope')
        if not math.isfinite(o.event.ts) or not o.event.eid:
            self._fail('event identity and finite timestamp are required')
        if received_at is not None and (isinstance(received_at, bool)
                or not isinstance(received_at, (int, float)) or not math.isfinite(received_at)):
            self._fail('received_at must be a finite number')
        payload = o.payload()
        if o.event.eid in self.records:
            if canonical(self.records[o.event.eid]) != canonical(payload):
                self._fail('conflicting duplicate event identity')
            self.duplicates += 1
            return 'duplicate'
        if (o.source, o.source_seq) in self.slots:
            self._fail('source sequence reused for a different event')
        if (received_at is not None and self.max_lateness_s is not None
                and received_at - o.event.ts > self.max_lateness_s):
            self._fail('record exceeds the declared lateness budget')
        if o.policy_version != self.version_at(o.event.ts):
            self._fail('record policy version does not match frozen event-time schedule')
        for fence_ts, fence_seq in self.watermarks[o.source]:
            if o.source_seq > fence_seq and o.event.ts <= fence_ts:
                self._fail('record contradicts source watermark completeness')
        if o.event.ts <= self.cutoff:
            self._fail('new event arrived behind the committed watermark')
        self.records[o.event.eid] = payload
        self.slots[(o.source, o.source_seq)] = o.event.eid
        try:
            self._flush()
        except Exception:
            self.records.pop(o.event.eid, None)
            self.slots.pop((o.source, o.source_seq), None)
            raise
        return 'accepted'

    def watermark(self, source, event_time, through_seq):
        if (not isinstance(source, str) or source not in self.sources
                or isinstance(event_time, bool) or not isinstance(event_time, (int, float))
                or not math.isfinite(event_time) or type(through_seq) is not int or through_seq < 0):
            self._fail('invalid watermark')
        fences = self.watermarks[source]
        if fences and (event_time < fences[-1][0] or through_seq < fences[-1][1]):
            self._fail('watermark time/sequence must not decrease')
        fences.append((float(event_time), through_seq))
        try:
            self._flush()
        except Exception:
            fences.pop()
            raise

    def close(self, source):
        if not isinstance(source, str) or source not in self.sources:
            self._fail('unknown closing source')
        self.closed.add(source)

    def _effective_watermark(self, source):
        valid = [t for t, seq in self.watermarks[source]
                 if all((source, i) in self.slots for i in range(1, seq + 1))]
        return max(valid, default=float('-inf'))

    def _flush(self):
        limit = min(self._effective_watermark(s) for s in self.sources)
        pending = [r for eid, r in self.records.items()
                   if eid not in self.committed_ids and r['event']['ts'] <= limit]
        next_prefixes = {scope: list(prefix) for scope, prefix in self.prefixes.items()}
        next_decisions = []
        next_committed = set()
        for record in sorted(pending, key=lambda r: (r['event']['ts'], r['event']['eid'])):
            e = Event(**record['event'])
            prefix = next_prefixes.setdefault(record['trace_id'], [])
            prefix.append(e)
            result = reference_eval(prefix, self.policies[record['policy_version']])
            next_decisions.append(dict(event_id=e.eid, trace_id=record['trace_id'],
                                       policy_version=record['policy_version'],
                                       alert_class=result.alert_class, top=list(result.top)))
            next_committed.add(e.eid)
        # Publish staged replay state only after every decision in the prefix succeeds.
        self.prefixes = next_prefixes
        self.decisions.extend(next_decisions)
        self.committed_ids.update(next_committed)
        self.cutoff = max(self.cutoff, limit)

    def summary(self):
        gaps = {s: [i for i in range(1, max((q for _, q in self.watermarks[s]), default=0) + 1)
                    if (s, i) not in self.slots] for s in self.sources}
        missing_marks = [s for s in self.sources if not self.watermarks[s]]
        pending = len(self.records) - len(self.committed_ids)
        complete = (not self.errors and not any(gaps.values()) and not missing_marks
                    and not pending and self.closed == set(self.sources))
        return dict(status='complete' if complete else 'incomplete',
                    sources=list(self.sources), observed=len(self.records),
                    committed=len(self.committed_ids), pending=pending,
                    duplicate_count=self.duplicates, sequence_gaps=gaps,
                    missing_watermarks=missing_marks, closed_sources=sorted(self.closed),
                    errors=list(self.errors), decisions=list(self.decisions))

    def checkpoint(self, path):
        """Persist a checksummed checkpoint with file and supported directory sync.

        The temporary file is created beside the destination so replacement is
        atomic on the same filesystem. POSIX directory fsync makes the rename
        durable where the filesystem supports it. Python's portable Windows API
        does not expose a directory handle suitable for fsync, so Windows gets
        flushed file contents plus atomic replacement, with directory-entry
        power-loss durability left to the platform/filesystem contract.
        """
        fingerprints = {str(v): hashlib.sha256(canonical(asdict(p)).encode()).hexdigest()
                        for v, p in self.policies.items()}
        value = dict(schema=2, sources=self.sources, schedule=self.schedule,
                     max_lateness_s=self.max_lateness_s,
                     policies=fingerprints, records=list(self.records.values()),
                     watermarks=self.watermarks, closed=sorted(self.closed),
                     duplicates=self.duplicates, errors=self.errors)
        value['sha256'] = hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                    mode='w', encoding='utf-8', newline='', dir=path.parent,
                    prefix=path.name + '.', suffix='.tmp', delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(canonical(value))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            temporary = None
            if os.name == 'posix':
                directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass

    @classmethod
    def restore(cls, path, policies):
        try:
            value = json.loads(Path(path).read_text(encoding='utf-8'))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise IngestionError('checkpoint is unreadable or invalid JSON') from exc
        if not isinstance(value, dict):
            raise IngestionError('checkpoint fields do not match schema 2')
        schema = value.get('schema')
        if type(schema) is not int or schema not in (1, 2):
            raise IngestionError('unsupported checkpoint schema')
        expected_fields = {'schema', 'sources', 'schedule', 'max_lateness_s', 'policies',
                           'records', 'watermarks', 'closed', 'duplicates', 'errors'}
        if schema == 2:
            expected_fields.add('sha256')
        if set(value) != expected_fields:
            raise IngestionError(f'checkpoint fields do not match schema {schema}')
        if schema == 2:
            checksum = value.get('sha256')
            payload = {key: item for key, item in value.items() if key != 'sha256'}
            try:
                expected_checksum = hashlib.sha256(canonical(payload).encode('utf-8')).hexdigest()
            except (TypeError, ValueError) as exc:
                raise IngestionError('checkpoint contains non-canonical values') from exc
            if not isinstance(checksum, str) or expected_checksum != checksum:
                raise IngestionError('checkpoint integrity checksum mismatch')
        if (not isinstance(value['sources'], list)
                or not isinstance(value['schedule'], list)
                or not isinstance(value['policies'], dict)
                or not isinstance(value['records'], list)
                or not isinstance(value['watermarks'], dict)
                or not isinstance(value['closed'], list)
                or type(value['duplicates']) is not int or value['duplicates'] < 0
                or not isinstance(value['errors'], list)
                or any(not isinstance(source, str) for source in value['sources'])
                or len(set(value['sources'])) != len(value['sources'])
                or any(not isinstance(error, str) for error in value['errors'])):
            raise IngestionError('checkpoint contains malformed state fields')
        if (any(not isinstance(row, dict) or set(row) != {'source', 'source_seq', 'trace_id',
                                                         'policy_version', 'event'}
                or not isinstance(row.get('event'), dict) for row in value['records'])
                or set(value['watermarks']) != set(value['sources'])
                or any(not isinstance(marks, list)
                       or any(not isinstance(mark, list) or len(mark) != 2 for mark in marks)
                       for marks in value['watermarks'].values())
                or any(not isinstance(source, str) for source in value['closed'])
                or len(set(value['closed'])) != len(value['closed'])):
            raise IngestionError('checkpoint contains malformed records or source state')
        try:
            coord = cls(value['sources'], policies, value['schedule'],
                        value['max_lateness_s'])
            fingerprints = {str(v): hashlib.sha256(canonical(asdict(p)).encode()).hexdigest()
                            for v, p in policies.items()}
        except (TypeError, ValueError, KeyError, OverflowError) as exc:
            raise IngestionError('checkpoint coordinator configuration is invalid') from exc
        if value['policies'] != fingerprints:
            raise IngestionError('checkpoint schema or immutable policies mismatch')
        if not set(value['closed']).issubset(coord.sources):
            raise IngestionError('checkpoint contains an unknown closed source')
        # Restore factual records first, then completeness fences; replay exactly.
        try:
            seen_ids = set()
            seen_slots = set()
            for r in value['records']:
                event = Event(**r['event'])
                observation = Observation(r['source'], r['source_seq'], r['trace_id'],
                                          r['policy_version'], event)
                if event.eid in seen_ids or (r['source'], r['source_seq']) in seen_slots:
                    raise IngestionError('checkpoint contains duplicate record identities')
                seen_ids.add(event.eid)
                seen_slots.add((r['source'], r['source_seq']))
                coord.record(observation)
            for source, marks in value['watermarks'].items():
                for ts, seq in marks:
                    coord.watermark(source, ts, seq)
        except IngestionError:
            raise
        except (TypeError, ValueError, KeyError, OverflowError) as exc:
            raise IngestionError('checkpoint records or watermarks are invalid') from exc
        coord.closed = set(value['closed'])
        coord.duplicates = value['duplicates']
        coord.errors = value['errors']
        return coord
