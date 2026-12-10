"""Main entry point for the STIX 2.1 IOC Parser MCP Apify Actor."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from apify import Actor

from .ssrf_fetch import RemoteFetchError, SSRFValidationError, fetch_remote_text
from .stix_engine import DEFAULT_STIX_BUNDLE, parse_stix_bundle

ACTOR_SLUG = 'stix-ioc-parser-mcp'
PRIMARY_EVENT = 'bundle-parsed'
USER_AGENT = f'Apify-{ACTOR_SLUG}/0.1 (+https://apify.com/quickdraw/{ACTOR_SLUG})'


async def charge_primary_event(count: int) -> int:
    """Charge Pay-Per-Event units only in live mode when bundle parsing succeeds."""
    if count <= 0:
        return 0
    try:
        await Actor.charge(event_name=PRIMARY_EVENT, count=count)
        Actor.log.info(f"Charged PPE event '{PRIMARY_EVENT}' x{count}")
    except Exception as exc:  # noqa: BLE001 - safe fallback when PPE is not configured locally
        Actor.log.debug(f'Pay-Per-Event charge skipped locally: {exc}')
    return count


def _collect_inline_bundles(raw_input: dict[str, Any]) -> list[tuple[str, str | dict[str, Any]]]:
    entries: list[tuple[str, str | dict[str, Any]]] = []
    single = raw_input.get('stixJson')
    if isinstance(single, str) and single.strip():
        entries.append(('inline:stixJson', single))
    elif isinstance(single, dict):
        entries.append(('inline:stixJson', single))

    raw_list = raw_input.get('stixBundles')
    if isinstance(raw_list, list):
        for idx, item in enumerate(raw_list, start=1):
            if isinstance(item, str) and item.strip():
                entries.append((f'inline:stixBundles[{idx}]', item))
            elif isinstance(item, dict):
                entries.append((f'inline:stixBundles[{idx}]', item))
    return entries


def _collect_urls(raw_input: dict[str, Any]) -> list[str]:
    raw_urls = raw_input.get('bundleUrls')
    if raw_urls is None:
        return []
    if not isinstance(raw_urls, list):
        raise ValueError("'bundleUrls' must be an array of HTTP/HTTPS URL strings.")
    urls: list[str] = []
    for item in raw_urls:
        if not isinstance(item, str):
            raise ValueError('Each entry in bundleUrls must be a string.')
        cleaned = item.strip()
        if cleaned:
            urls.append(cleaned)
    return urls


async def main() -> None:
    """Run the STIX 2.1 IOC Parser MCP Apify Actor."""
    async with Actor:
        started_at = datetime.now(timezone.utc)
        raw_input = await Actor.get_input() or {}

        if not isinstance(raw_input, dict):
            await Actor.fail(status_message='Actor input must be a JSON object.')
            return

        dry_run = bool(raw_input.get('dryRun', True))
        defang = bool(raw_input.get('defang', False))
        raw_types = raw_input.get('iocTypes')
        allowed_ioc_types = (
            {str(t).strip().lower() for t in raw_types if str(t).strip()}
            if isinstance(raw_types, list) and raw_types
            else None
        )

        try:
            urls = _collect_urls(raw_input)
        except ValueError as exc:
            await Actor.fail(status_message=f'Invalid input: {exc}')
            return

        payloads: list[tuple[str, str | dict[str, Any]]] = _collect_inline_bundles(raw_input)
        for u in urls:
            try:
                final_url, text = await fetch_remote_text(u, user_agent=USER_AGENT)
                payloads.append((final_url, text))
            except (SSRFValidationError, RemoteFetchError) as exc:
                await Actor.fail(status_message=f'Remote STIX fetch failed ({u}): {exc}')
                return

        if not payloads:
            payloads.append(('sample:default', json.dumps(DEFAULT_STIX_BUNDLE)))

        Actor.log.info(
            f'Starting {ACTOR_SLUG}: bundles={len(payloads)} | defang={defang} | dryRun={dry_run}'
        )

        succeeded_count = 0
        failed_count = 0
        total_iocs = 0
        billed_count = 0

        for idx, (source, payload) in enumerate(payloads, start=1):
            try:
                parsed = parse_stix_bundle(
                    payload,
                    source=source,
                    allowed_ioc_types=allowed_ioc_types,
                    defang=defang,
                )
                record = {
                    'index': idx,
                    **parsed,
                    'status': 'dry_run_validated' if dry_run else 'succeeded',
                    'dryRun': dry_run,
                }
                succeeded_count += 1
                total_iocs += len(parsed['iocs'])
                await Actor.push_data(record)
                if not dry_run:
                    billed_count += await charge_primary_event(1)
            except ValueError as exc:
                failed_count += 1
                await Actor.push_data(
                    {
                        'index': idx,
                        'source': source,
                        'bundleId': None,
                        'validation': {'valid': False, 'errorCount': 1, 'warningCount': 0, 'errors': [], 'warnings': []},
                        'summary': {},
                        'iocs': [],
                        'mitreAttack': [],
                        'relationships': [],
                        'status': 'error',
                        'dryRun': dry_run,
                        'error': str(exc),
                    }
                )

        finished_at = datetime.now(timezone.utc)
        output_summary = {
            'actor': ACTOR_SLUG,
            'dryRun': dry_run,
            'billedEvent': PRIMARY_EVENT if billed_count > 0 else None,
            'billedCount': billed_count,
            'bundlesProcessed': len(payloads),
            'succeededCount': succeeded_count,
            'failedCount': failed_count,
            'totalIocsExtracted': total_iocs,
            'durationSeconds': round((finished_at - started_at).total_seconds(), 3),
            'finishedAt': finished_at.isoformat(),
        }
        await Actor.set_value('OUTPUT', output_summary)
        Actor.log.info(
            f'Completed {ACTOR_SLUG}: succeeded={succeeded_count} | failed={failed_count} | '
            f'iocs={total_iocs} | billedCount={billed_count} | dryRun={dry_run}'
        )
