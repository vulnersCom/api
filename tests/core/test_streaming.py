"""Lazy JSON-array archive streaming, gzip/zip decode, cap, and stream responses."""

from __future__ import annotations

import gzip
import inspect
import io
import zipfile
from typing import ClassVar

import httpx
import meteorjson
import pytest
import respx

from vulners._client import AsyncVulners, Vulners
from vulners._exceptions import APIResponseValidationError

KEY = "SYNTHETIC-TEST-KEY"
BASE = "https://vulners.com"
COLLECTION = f"{BASE}/api/v4/archive/collection"
GET_COLLECTION = f"{BASE}/api/v3/archive/collection/"
LUCENE = f"{BASE}/api/v3/search/lucene/"


def _json_array(records: list[object]) -> bytes:
    # Real archive shape: a single pretty-printed JSON array, one element per line.
    if not records:
        return b"[]"
    return b"[\n" + b",\n".join(meteorjson.dumps(r) for r in records) + b"\n]"


def _gzip_array(records: list[object]) -> httpx.Response:
    return httpx.Response(
        200,
        content=gzip.compress(_json_array(records)),
        headers={"content-type": "application/x-gzip-compressed"},
    )


def _zip_array(records: list[object], name: str = "cve.json") -> httpx.Response:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, _json_array(records))
    return httpx.Response(
        200, content=buf.getvalue(), headers={"content-type": "application/x-zip-compressed"}
    )


def _plain_array(records: list[object]) -> httpx.Response:
    return httpx.Response(
        200, content=_json_array(records), headers={"content-type": "application/json"}
    )


class TestIterCollectionSync:
    @respx.mock
    def test_gzip_array_records(self):
        records = [{"id": "CVE-1"}, {"id": "CVE-2"}, {"id": "CVE-3"}]
        route = respx.get(COLLECTION).mock(return_value=_gzip_array(records))
        with Vulners(KEY) as client:
            out = list(client.archive.iter_collection("cve"))
        assert out == records
        assert route.calls.last.request.url.params["type"] == "cve"

    @respx.mock
    def test_is_lazy_generator(self):
        route = respx.get(COLLECTION).mock(return_value=_gzip_array([{"id": "A"}, {"id": "B"}]))
        with Vulners(KEY) as client:
            gen = client.archive.iter_collection("cve")
            assert inspect.isgenerator(gen)
            assert route.call_count == 0  # nothing sent until the first item is pulled
            first = next(gen)
            assert first == {"id": "A"}
            assert route.call_count == 1

    @respx.mock
    def test_plain_array_records(self):
        # An uncompressed JSON array (application/json) streams through too.
        records = [{"id": "X"}, {"id": "Y"}]
        respx.get(COLLECTION).mock(return_value=_plain_array(records))
        with Vulners(KEY) as client:
            assert list(client.archive.iter_collection("cve")) == records

    @respx.mock
    def test_zip_array_records(self):
        # v3-shaped wire: application/x-zip-compressed with a single inner cve.json.
        records = [{"id": "Z1"}, {"id": "Z2"}]
        respx.get(COLLECTION).mock(return_value=_zip_array(records))
        with Vulners(KEY) as client:
            assert list(client.archive.iter_collection("cve")) == records

    @respx.mock
    def test_max_response_bytes_aborts_decompression_bomb(self):
        # Highly compressible: small on the wire, large once inflated.
        records = [{"id": "CVE-1"}] * 2000
        respx.get(COLLECTION).mock(return_value=_gzip_array(records))
        with Vulners(KEY, max_response_bytes=500) as client:
            with pytest.raises(APIResponseValidationError):
                list(client.archive.iter_collection("cve"))

    @respx.mock
    def test_error_status_raises_before_streaming(self):
        respx.get(COLLECTION).mock(
            return_value=httpx.Response(
                403, content=meteorjson.dumps({"result": "error", "data": {"error": "no key"}})
            )
        )
        with Vulners(KEY) as client:
            with pytest.raises(Exception) as exc:
                list(client.archive.iter_collection("cve"))
        assert exc.value.__class__.__name__ == "PermissionDeniedError"


class TestBufferedGetCollection:
    @respx.mock
    def test_get_collection_zip_returns_parsed_array(self):
        # Buffered v3 path over x-zip-compressed: whole archive decoded to the array.
        records = [{"id": "CVE-1"}, {"id": "CVE-2"}]
        respx.get(GET_COLLECTION).mock(return_value=_zip_array(records))
        with Vulners(KEY) as client:
            assert client.archive.get_collection("cve") == records

    @respx.mock
    def test_get_collection_gzip_returns_parsed_array(self):
        records = [{"id": "CVE-1"}]
        respx.get(GET_COLLECTION).mock(return_value=_gzip_array(records))
        with Vulners(KEY) as client:
            assert client.archive.get_collection("cve") == records


class TestIterCollectionAsync:
    @respx.mock
    async def test_gzip_array_records(self):
        records = [{"id": "CVE-1"}, {"id": "CVE-2"}]
        respx.get(COLLECTION).mock(return_value=_gzip_array(records))
        async with AsyncVulners(KEY) as client:
            out = [r async for r in client.archive.aiter_collection("cve")]
        assert out == records

    @respx.mock
    async def test_zip_array_records(self):
        records = [{"id": "Z1"}, {"id": "Z2"}]
        respx.get(COLLECTION).mock(return_value=_zip_array(records))
        async with AsyncVulners(KEY) as client:
            out = [r async for r in client.archive.aiter_collection("cve")]
        assert out == records

    @respx.mock
    async def test_max_response_bytes_aborts(self):
        records = [{"id": "CVE-1"}] * 2000
        respx.get(COLLECTION).mock(return_value=_gzip_array(records))
        async with AsyncVulners(KEY, max_response_bytes=500) as client:
            with pytest.raises(APIResponseValidationError):
                _ = [r async for r in client.archive.aiter_collection("cve")]


class TestStreamRedirect:
    @respx.mock
    def test_follows_302_to_storage_and_strips_key(self):
        records = [{"id": "CVE-1"}]
        gcs = "https://storage.googleapis.com/vulners/cve.json.gz?sig=abc"
        respx.get(COLLECTION).mock(return_value=httpx.Response(302, headers={"location": gcs}))
        gcs_route = respx.get(gcs).mock(return_value=_gzip_array(records))
        with Vulners(KEY) as client:
            out = list(client.archive.iter_collection("cve"))
        assert out == records
        # cross-origin hop drops the credential (transport SSRF/key-strip policy)
        assert "x-api-key" not in gcs_route.calls.last.request.headers

    @respx.mock
    async def test_async_follows_302_to_storage_and_strips_key(self):
        # Async mirror: the 302-to-storage cross-origin key strip end-to-end.
        records = [{"id": "CVE-1"}, {"id": "CVE-2"}]
        gcs = "https://storage.googleapis.com/vulners/cve.json.gz?sig=abc"
        respx.get(COLLECTION).mock(return_value=httpx.Response(302, headers={"location": gcs}))
        gcs_route = respx.get(gcs).mock(return_value=_gzip_array(records))
        async with AsyncVulners(KEY) as client:
            out = [r async for r in client.archive.aiter_collection("cve")]
        assert out == records
        assert "x-api-key" not in gcs_route.calls.last.request.headers


class TestArchiveRecordNormalization:
    """Streamed records in the raw ES-hit shape are unwrapped to ``_source``;
    plain records pass through untouched (enveloped + plain mixed in one body)."""

    _ENVELOPED: ClassVar[dict] = {
        "_index": "bulletins",
        "_type": "_doc",
        "_id": "CVE-1",
        "_score": 1.0,
        "_source": {"id": "CVE-1"},
    }
    _PLAIN: ClassVar[dict] = {"id": "CVE-2"}

    @respx.mock
    def test_sync_gzip_stream_normalizes(self):
        respx.get(COLLECTION).mock(return_value=_gzip_array([self._ENVELOPED, self._PLAIN]))
        with Vulners(KEY) as client:
            out = list(client.archive.iter_collection("cve"))
        assert out == [{"id": "CVE-1"}, {"id": "CVE-2"}]

    @respx.mock
    def test_sync_zip_stream_normalizes(self):
        respx.get(COLLECTION).mock(return_value=_zip_array([self._ENVELOPED, self._PLAIN]))
        with Vulners(KEY) as client:
            out = list(client.archive.iter_collection("cve"))
        assert out == [{"id": "CVE-1"}, {"id": "CVE-2"}]

    @respx.mock
    async def test_async_gzip_stream_normalizes(self):
        respx.get(COLLECTION).mock(return_value=_gzip_array([self._ENVELOPED, self._PLAIN]))
        async with AsyncVulners(KEY) as client:
            out = [r async for r in client.archive.aiter_collection("cve")]
        assert out == [{"id": "CVE-1"}, {"id": "CVE-2"}]

    @respx.mock
    async def test_async_zip_stream_normalizes(self):
        respx.get(COLLECTION).mock(return_value=_zip_array([self._ENVELOPED, self._PLAIN]))
        async with AsyncVulners(KEY) as client:
            out = [r async for r in client.archive.aiter_collection("cve")]
        assert out == [{"id": "CVE-1"}, {"id": "CVE-2"}]


def _search_envelope(*ids: str) -> httpx.Response:
    data = {"search": [{"_source": {"id": i}} for i in ids], "total": len(ids)}
    return httpx.Response(200, content=meteorjson.dumps({"result": "OK", "data": data}))


class TestWithStreamingResponse:
    @respx.mock
    def test_parse_returns_page(self):
        respx.post(LUCENE).mock(return_value=_search_envelope("CVE-9"))
        with Vulners(KEY) as client:
            with client.search.with_streaming_response.query("ssh") as resp:
                assert resp.status_code == 200
                page = resp.parse()
        assert page.total == 1
        assert page.data[0].id == "CVE-9"

    @respx.mock
    def test_iter_bytes_over_live_body(self):
        body = meteorjson.dumps({"result": "OK", "data": {"search": [], "total": 0}})
        respx.post(LUCENE).mock(
            return_value=httpx.Response(
                200, content=body, headers={"content-type": "application/json"}
            )
        )
        with Vulners(KEY) as client:
            with client.search.with_streaming_response.query("ssh") as resp:
                collected = b"".join(resp.iter_bytes())
        assert collected == body

    @respx.mock
    async def test_async_parse_returns_page(self):
        respx.post(LUCENE).mock(return_value=_search_envelope("CVE-9"))
        async with AsyncVulners(KEY) as client:
            async with await client.search.with_streaming_response.query("ssh") as resp:
                assert resp.status_code == 200
                page = await resp.parse()
        assert page.data[0].id == "CVE-9"

    @respx.mock
    async def test_async_iter_lines(self):
        body = meteorjson.dumps({"result": "OK", "data": {"search": [], "total": 0}})
        respx.post(LUCENE).mock(
            return_value=httpx.Response(
                200, content=body, headers={"content-type": "application/json"}
            )
        )
        async with AsyncVulners(KEY) as client:
            async with await client.search.with_streaming_response.query("ssh") as resp:
                lines = [line async for line in resp.iter_lines()]
        assert lines == [body.decode()]


FAMILY = f"{BASE}/api/v4/archive/family"
FAMILY_UPDATE = f"{BASE}/api/v4/archive/family-update"


class TestIterFamilySync:
    @respx.mock
    def test_gzip_array_records_and_name_param(self):
        records = [{"id": "EDB-1"}, {"id": "EDB-2"}]
        route = respx.get(FAMILY).mock(return_value=_gzip_array(records))
        with Vulners(KEY) as client:
            out = list(client.archive.iter_family("exploit"))
        assert out == records
        assert route.calls.last.request.url.params["name"] == "exploit"

    @respx.mock
    def test_update_from_uses_family_update_endpoint(self):
        from datetime import datetime, timezone

        records = [{"id": "EDB-3"}]
        route = respx.get(FAMILY_UPDATE).mock(return_value=_gzip_array(records))
        after = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        with Vulners(KEY) as client:
            out = list(client.archive.iter_family("exploit", update_from=after))
        assert out == records
        params = route.calls.last.request.url.params
        assert params["name"] == "exploit"
        assert params["after"] == after.isoformat()


class TestIterFamilyAsync:
    @respx.mock
    async def test_gzip_array_records_and_name_param(self):
        records = [{"id": "EDB-1"}]
        route = respx.get(FAMILY).mock(return_value=_gzip_array(records))
        async with AsyncVulners(KEY) as client:
            out = [r async for r in client.archive.iter_family("exploit")]
        assert out == records
        assert route.calls.last.request.url.params["name"] == "exploit"

    @respx.mock
    async def test_update_from_uses_family_update_endpoint(self):
        from datetime import datetime, timezone

        records = [{"id": "EDB-9"}]
        route = respx.get(FAMILY_UPDATE).mock(return_value=_gzip_array(records))
        after = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        async with AsyncVulners(KEY) as client:
            out = [r async for r in client.archive.iter_family("exploit", update_from=after)]
        assert out == records
        assert route.calls.last.request.url.params["after"] == after.isoformat()
