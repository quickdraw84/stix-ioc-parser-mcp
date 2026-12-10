"""STIX 2.1 bundle parser, SDO/SRO validator, IOC extractor, and MITRE ATT&CK mapper."""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from typing import Any

STIX_ID_RE = re.compile(
    r'^[a-z][a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    re.IGNORECASE,
)
ISO_TS_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$')
CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
MITRE_ID_RE = re.compile(r'^(?:TA\d{4}|T\d{4}(?:\.\d{3})?|S\d{4}|G\d{4}|M\d{4}|DS\d{4})$', re.IGNORECASE)

SDO_TYPES = frozenset(
    {
        'attack-pattern',
        'campaign',
        'course-of-action',
        'grouping',
        'identity',
        'incident',
        'indicator',
        'infrastructure',
        'intrusion-set',
        'location',
        'malware',
        'malware-analysis',
        'note',
        'observed-data',
        'opinion',
        'report',
        'threat-actor',
        'tool',
        'vulnerability',
    }
)
SRO_TYPES = frozenset({'relationship', 'sighting'})

STIX_PATTERN_CLAUSE_RE = re.compile(
    r"([a-z0-9_-]+(?::[a-z0-9_.'-]+)+)\s*(?:=|IN|MATCHES|LIKE)\s*(?:'([^']*)'|\(([^)]*)\))",
    re.IGNORECASE,
)

DEFAULT_STIX_BUNDLE: dict[str, Any] = {
    'type': 'bundle',
    'id': 'bundle--44af6c39-c09b-49c5-9de2-394224b04700',
    'objects': [
        {
            'type': 'threat-actor',
            'spec_version': '2.1',
            'id': 'threat-actor--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f',
            'created': '2026-10-01T12:00:00Z',
            'modified': '2026-10-01T12:00:00Z',
            'name': 'APT-Demo',
            'threat_actor_types': ['nation-state'],
        },
        {
            'type': 'malware',
            'spec_version': '2.1',
            'id': 'malware--31b940d4-6f7f-459a-80ea-9c1f17b5891b',
            'created': '2026-10-01T12:05:00Z',
            'modified': '2026-10-01T12:05:00Z',
            'name': 'CobaltBeacon',
            'is_family': True,
        },
        {
            'type': 'attack-pattern',
            'spec_version': '2.1',
            'id': 'attack-pattern--7e33a43e-e34b-40ec-89da-36c9bb2cacd5',
            'created': '2026-10-01T12:10:00Z',
            'modified': '2026-10-01T12:10:00Z',
            'name': 'PowerShell Execution',
            'external_references': [
                {
                    'source_name': 'mitre-attack',
                    'external_id': 'T1059.001',
                    'url': 'https://attack.mitre.org/techniques/T1059/001',
                }
            ],
            'kill_chain_phases': [{'kill_chain_name': 'mitre-attack', 'phase_name': 'execution'}],
        },
        {
            'type': 'vulnerability',
            'spec_version': '2.1',
            'id': 'vulnerability--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061',
            'created': '2026-10-01T12:12:00Z',
            'modified': '2026-10-01T12:12:00Z',
            'name': 'CVE-2024-3094',
            'external_references': [{'source_name': 'cve', 'external_id': 'CVE-2024-3094'}],
        },
        {
            'type': 'indicator',
            'spec_version': '2.1',
            'id': 'indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd99',
            'created': '2026-10-01T12:15:00Z',
            'modified': '2026-10-01T12:15:00Z',
            'name': 'C2 Beacon Indicators',
            'indicator_types': ['malicious-activity'],
            'pattern': (
                "[ipv4-addr:value = '198.51.100.42' OR domain-name:value = 'c2.example.invalid' "
                "OR url:value = 'https://c2.example.invalid/gate' "
                "OR file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' "
                "OR email-addr:value = 'ops@c2.example.invalid']"
            ),
            'pattern_type': 'stix',
            'valid_from': '2026-10-01T12:15:00Z',
            'confidence': 90,
        },
        {
            'type': 'ipv6-addr',
            'spec_version': '2.1',
            'id': 'ipv6-addr--1a2b3c4d-1111-4222-8333-444455556666',
            'value': '2001:db8::42',
        },
        {
            'type': 'file',
            'spec_version': '2.1',
            'id': 'file--9f8e7d6c-1111-4222-8333-444455556666',
            'name': 'dropper.bin',
            'hashes': {
                'MD5': 'd41d8cd98f00b204e9800998ecf8427e',
                'SHA-1': 'da39a3ee5e6b4b0d3255bfef95601890afd80709',
            },
        },
        {
            'type': 'relationship',
            'spec_version': '2.1',
            'id': 'relationship--57da9224-2b8a-4e1a-a3c1-111122223333',
            'created': '2026-10-01T12:20:00Z',
            'modified': '2026-10-01T12:20:00Z',
            'relationship_type': 'uses',
            'source_ref': 'threat-actor--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f',
            'target_ref': 'malware--31b940d4-6f7f-459a-80ea-9c1f17b5891b',
        },
        {
            'type': 'relationship',
            'spec_version': '2.1',
            'id': 'relationship--67da9224-2b8a-4e1a-a3c1-111122223334',
            'created': '2026-10-01T12:21:00Z',
            'modified': '2026-10-01T12:21:00Z',
            'relationship_type': 'indicates',
            'source_ref': 'indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd99',
            'target_ref': 'malware--31b940d4-6f7f-459a-80ea-9c1f17b5891b',
        },
        {
            'type': 'relationship',
            'spec_version': '2.1',
            'id': 'relationship--77da9224-2b8a-4e1a-a3c1-111122223335',
            'created': '2026-10-01T12:22:00Z',
            'modified': '2026-10-01T12:22:00Z',
            'relationship_type': 'uses',
            'source_ref': 'malware--31b940d4-6f7f-459a-80ea-9c1f17b5891b',
            'target_ref': 'attack-pattern--7e33a43e-e34b-40ec-89da-36c9bb2cacd5',
        },
    ],
}


def _defang_value(ioc_type: str, value: str) -> str:
    if ioc_type == 'url':
        return value.replace('https://', 'hxxps://').replace('http://', 'hxxp://').replace('.', '[.]')
    if ioc_type in ('domain', 'ipv4', 'email'):
        return value.replace('.', '[.]').replace('@', '[@]')
    return value


def _classify_path(path: str, value: str) -> str | None:
    p = path.lower().replace("'", '')
    if p.startswith('ipv4-addr:'):
        return 'ipv4'
    if p.startswith('ipv6-addr:'):
        return 'ipv6'
    if p.startswith('domain-name:'):
        return 'domain'
    if p.startswith('url:'):
        return 'url'
    if p.startswith('email-addr:'):
        return 'email'
    if 'hashes.sha-256' in p or 'hashes.sha256' in p:
        return 'sha256'
    if 'hashes.sha-1' in p or 'hashes.sha1' in p:
        return 'sha1'
    if 'hashes.md5' in p:
        return 'md5'
    if 'dst_ref.value' in p or 'src_ref.value' in p:
        try:
            ip_obj = ipaddress.ip_address(value)
            return 'ipv6' if ip_obj.version == 6 else 'ipv4'
        except ValueError:
            return 'domain'
    return None


def _normalize_hash_name(algo: str) -> str | None:
    clean = re.sub(r'[^a-z0-9]', '', algo.lower())
    if clean in ('md5', 'sha1', 'sha256'):
        return clean
    return None


def _validate_object(
    obj: Any,
    idx: int,
    object_ids: set[str],
    errors: list[dict[str, str]],
    warnings: list[dict[str, str]],
) -> None:
    if not isinstance(obj, dict):
        errors.append({'objectId': f'objects[{idx}]', 'message': 'STIX object must be a JSON object.'})
        return

    obj_type = obj.get('type')
    obj_id = obj.get('id')
    if not isinstance(obj_type, str) or not obj_type:
        errors.append({'objectId': str(obj_id or f'objects[{idx}]'), 'message': "Missing required 'type'."})
        return
    if not isinstance(obj_id, str) or not STIX_ID_RE.match(obj_id) or not obj_id.startswith(f'{obj_type}--'):
        errors.append(
            {'objectId': str(obj_id or f'objects[{idx}]'), 'message': f"Invalid STIX 2.1 id '{obj_id}' for type '{obj_type}'."}
        )

    spec_ver = obj.get('spec_version')
    if spec_ver != '2.1':
        warnings.append(
            {'objectId': str(obj_id), 'message': f"Expected spec_version '2.1', got '{spec_ver or 'missing'}'."}
        )

    if obj_type in SDO_TYPES or obj_type in SRO_TYPES:
        for req in ('created', 'modified'):
            val = obj.get(req)
            if not isinstance(val, str) or not ISO_TS_RE.match(val):
                errors.append({'objectId': str(obj_id), 'message': f"Missing or invalid ISO-8601 '{req}' timestamp."})

    if obj_type == 'indicator':
        for req in ('pattern', 'pattern_type', 'valid_from'):
            if not obj.get(req):
                errors.append({'objectId': str(obj_id), 'message': f"Indicator missing required '{req}'."})
    elif obj_type == 'malware' and 'is_family' not in obj:
        errors.append({'objectId': str(obj_id), 'message': "Malware SDO missing required boolean 'is_family'."})
    elif obj_type == 'relationship':
        for req in ('relationship_type', 'source_ref', 'target_ref'):
            if not obj.get(req):
                errors.append({'objectId': str(obj_id), 'message': f"Relationship SRO missing required '{req}'."})
        for ref_key in ('source_ref', 'target_ref'):
            ref_val = obj.get(ref_key)
            if isinstance(ref_val, str) and ref_val not in object_ids:
                warnings.append(
                    {'objectId': str(obj_id), 'message': f"{ref_key} '{ref_val}' is not present inside this bundle."}
                )
    elif obj_type == 'sighting':
        ref_val = obj.get('sighting_of_ref')
        if not ref_val:
            errors.append({'objectId': str(obj_id), 'message': "Sighting SRO missing required 'sighting_of_ref'."})
        elif isinstance(ref_val, str) and ref_val not in object_ids:
            warnings.append(
                {'objectId': str(obj_id), 'message': f"sighting_of_ref '{ref_val}' is not present inside this bundle."}
            )


def parse_stix_bundle(
    raw_payload: str | dict[str, Any],
    *,
    source: str,
    allowed_ioc_types: set[str] | None = None,
    defang: bool = False,
) -> dict[str, Any]:
    """Parse and validate a STIX 2.1 bundle, returning IOCs, MITRE ATT&CK mappings, and graph edges."""
    if isinstance(raw_payload, str):
        try:
            doc = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            raise ValueError(f'Invalid STIX JSON in {source}: {exc}') from exc
    elif isinstance(raw_payload, dict):
        doc = raw_payload
    else:
        raise ValueError(f'STIX payload in {source} must be a JSON string or object.')

    if not isinstance(doc, dict):
        raise ValueError(f'STIX bundle root in {source} must be a JSON object.')

    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    bundle_id = doc.get('id')
    if doc.get('type') != 'bundle':
        raise ValueError(f"STIX payload in {source} must have type='bundle'.")
    if not isinstance(bundle_id, str) or not bundle_id.startswith('bundle--') or not STIX_ID_RE.match(bundle_id):
        errors.append({'objectId': str(bundle_id or '<bundle>'), 'message': f"Invalid bundle id '{bundle_id}'."})

    objects = doc.get('objects')
    if not isinstance(objects, list):
        raise ValueError(f"STIX bundle in {source} is missing 'objects' array.")

    by_id: dict[str, dict[str, Any]] = {}
    type_counts: Counter[str] = Counter()
    for obj in objects:
        if isinstance(obj, dict):
            if isinstance(obj.get('id'), str):
                by_id[obj['id']] = obj
            if isinstance(obj.get('type'), str):
                type_counts[obj['type']] += 1

    object_ids = set(by_id.keys())
    for idx, obj in enumerate(objects):
        _validate_object(obj, idx, object_ids, errors, warnings)

    iocs_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    mitre_items: list[dict[str, Any]] = []
    mitre_seen: set[tuple[str, str]] = set()
    relationships: list[dict[str, Any]] = []

    def add_ioc(
        ioc_type: str,
        value: str,
        *,
        source_obj_id: str,
        source_obj_type: str,
        extraction_method: str,
        confidence: int | None = None,
        valid_from: str | None = None,
        labels: list[str] | None = None,
    ) -> None:
        clean_val = value.strip()
        if not clean_val:
            return
        if allowed_ioc_types and ioc_type not in allowed_ioc_types:
            return
        norm_val = clean_val.upper() if ioc_type == 'cve' else clean_val
        key = (ioc_type, norm_val.lower() if ioc_type in ('domain', 'md5', 'sha1', 'sha256') else norm_val)
        formatted_val = _defang_value(ioc_type, norm_val) if defang else norm_val
        if key not in iocs_by_key:
            iocs_by_key[key] = {
                'iocType': ioc_type,
                'value': formatted_val,
                'rawValue': norm_val,
                'sourceObjectIds': [source_obj_id],
                'sourceTypes': [source_obj_type],
                'extractionMethods': [extraction_method],
                'confidence': confidence,
                'validFrom': valid_from,
                'labels': list(labels or []),
            }
        else:
            rec = iocs_by_key[key]
            if source_obj_id not in rec['sourceObjectIds']:
                rec['sourceObjectIds'].append(source_obj_id)
            if source_obj_type not in rec['sourceTypes']:
                rec['sourceTypes'].append(source_obj_type)
            if extraction_method not in rec['extractionMethods']:
                rec['extractionMethods'].append(extraction_method)

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        otype = str(obj.get('type') or '')
        oid = str(obj.get('id') or '')

        # Extract MITRE ATT&CK references & CVEs from external_references
        ext_refs = obj.get('external_references')
        if isinstance(ext_refs, list):
            for ref in ext_refs:
                if not isinstance(ref, dict):
                    continue
                src_name = str(ref.get('source_name') or '')
                ext_id = str(ref.get('external_id') or '').strip()
                if 'mitre' in src_name.lower() or (ext_id and MITRE_ID_RE.match(ext_id)):
                    if ext_id and (oid, ext_id) not in mitre_seen:
                        mitre_seen.add((oid, ext_id))
                        tactics = [
                            str(kp.get('phase_name'))
                            for kp in (obj.get('kill_chain_phases') or [])
                            if isinstance(kp, dict) and kp.get('phase_name')
                        ]
                        mitre_items.append(
                            {
                                'objectId': oid,
                                'objectType': otype,
                                'name': obj.get('name'),
                                'techniqueId': ext_id.upper(),
                                'sourceName': src_name or 'mitre-attack',
                                'url': ref.get('url'),
                                'tactics': tactics,
                            }
                        )
                if ext_id and CVE_RE.fullmatch(ext_id):
                    add_ioc(
                        'cve',
                        ext_id.upper(),
                        source_obj_id=oid,
                        source_obj_type=otype,
                        extraction_method='external_reference',
                    )

        if otype == 'vulnerability' and isinstance(obj.get('name'), str):
            for m in CVE_RE.findall(obj['name']):
                add_ioc(
                    'cve',
                    m.upper(),
                    source_obj_id=oid,
                    source_obj_type=otype,
                    extraction_method='vulnerability_sdo',
                )

        if otype == 'indicator' and isinstance(obj.get('pattern'), str):
            labels = [str(x) for x in (obj.get('indicator_types') or obj.get('labels') or [])]
            conf = obj.get('confidence') if isinstance(obj.get('confidence'), int) else None
            valid_from = obj.get('valid_from') if isinstance(obj.get('valid_from'), str) else None
            for match in STIX_PATTERN_CLAUSE_RE.finditer(obj['pattern']):
                lhs = match.group(1)
                single_val = match.group(2)
                in_vals = match.group(3)
                raw_vals = [single_val] if single_val is not None else [
                    v.strip().strip("'") for v in (in_vals or '').split(',') if v.strip()
                ]
                for val in raw_vals:
                    ioc_type = _classify_path(lhs, val)
                    if ioc_type:
                        add_ioc(
                            ioc_type,
                            val,
                            source_obj_id=oid,
                            source_obj_type='indicator',
                            extraction_method='stix_pattern',
                            confidence=conf,
                            valid_from=valid_from,
                            labels=labels,
                        )

        # Standalone SCOs
        if otype in ('ipv4-addr', 'ipv6-addr', 'domain-name', 'url', 'email-addr') and isinstance(
            obj.get('value'), str
        ):
            sco_map = {
                'ipv4-addr': 'ipv4',
                'ipv6-addr': 'ipv6',
                'domain-name': 'domain',
                'url': 'url',
                'email-addr': 'email',
            }
            add_ioc(
                sco_map[otype],
                obj['value'],
                source_obj_id=oid,
                source_obj_type=otype,
                extraction_method='sco_object',
            )
        elif otype == 'file' and isinstance(obj.get('hashes'), dict):
            for algo, digest in obj['hashes'].items():
                htype = _normalize_hash_name(str(algo))
                if htype and isinstance(digest, str):
                    add_ioc(
                        htype,
                        digest,
                        source_obj_id=oid,
                        source_obj_type='file',
                        extraction_method='sco_file_hash',
                    )

        # Relationships & Sightings -> graph edges
        if otype == 'relationship':
            src_ref = str(obj.get('source_ref') or '')
            tgt_ref = str(obj.get('target_ref') or '')
            src_obj = by_id.get(src_ref, {})
            tgt_obj = by_id.get(tgt_ref, {})
            relationships.append(
                {
                    'id': oid,
                    'relationshipType': obj.get('relationship_type'),
                    'sourceRef': src_ref,
                    'sourceType': src_obj.get('type') or (src_ref.split('--')[0] if '--' in src_ref else None),
                    'sourceName': src_obj.get('name') or src_obj.get('value'),
                    'targetRef': tgt_ref,
                    'targetType': tgt_obj.get('type') or (tgt_ref.split('--')[0] if '--' in tgt_ref else None),
                    'targetName': tgt_obj.get('name') or tgt_obj.get('value'),
                    'resolvedInBundle': (src_ref in by_id) and (tgt_ref in by_id),
                }
            )
        elif otype == 'sighting':
            of_ref = str(obj.get('sighting_of_ref') or '')
            of_obj = by_id.get(of_ref, {})
            for observer in obj.get('where_sighted_refs') or [None]:
                obs_str = str(observer) if observer else None
                obs_obj = by_id.get(obs_str, {}) if obs_str else {}
                relationships.append(
                    {
                        'id': oid,
                        'relationshipType': 'sighted',
                        'sourceRef': obs_str or oid,
                        'sourceType': obs_obj.get('type') or 'sighting',
                        'sourceName': obs_obj.get('name'),
                        'targetRef': of_ref,
                        'targetType': of_obj.get('type'),
                        'targetName': of_obj.get('name') or of_obj.get('value'),
                        'resolvedInBundle': of_ref in by_id,
                    }
                )

    iocs = list(iocs_by_key.values())
    ioc_type_counts = Counter(i['iocType'] for i in iocs)

    return {
        'source': source,
        'bundleId': bundle_id,
        'validation': {
            'valid': len(errors) == 0,
            'errorCount': len(errors),
            'warningCount': len(warnings),
            'errors': errors,
            'warnings': warnings,
        },
        'summary': {
            'objectCount': len(objects),
            'objectTypes': dict(type_counts),
            'iocCount': len(iocs),
            'iocTypeCounts': dict(ioc_type_counts),
            'mitreAttackCount': len(mitre_items),
            'relationshipCount': len(relationships),
            'defanged': defang,
        },
        'iocs': iocs,
        'mitreAttack': mitre_items,
        'relationships': relationships,
        'error': None,
    }
