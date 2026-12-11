"""Async ``search`` resource (unasyncd source for the sync ``search`` resource).

Representative slice of the search domain: Lucene search returning a typed
:class:`AsyncSearchPage` (cursor-aware, auto-paginating to the 10k window), an
auto-paginating :meth:`aiter_query`, and single / multi document lookup. Rows are
built through :func:`construct_bulletin`, so each row is the family-specific
:class:`Bulletin` subclass for its ``bulletinFamily``.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Sequence
from typing import Any, Literal

import httpx

from ..._base_client import RequestSpec
from ..._exceptions import SearchWindowExceeded
from ..._models.bulletin import Bulletin, construct_bulletin
from ..._pagination import SEARCH_WINDOW, AsyncSearchPage
from ..._types import NotGiven, not_given
from . import _base
from .misc import _AUTOCOMPLETE, _BURP_RULES, _SEARCH_CPE, _SUGGEST, _autocomplete

_SEARCH_SPEC = RequestSpec(
    "POST", "/api/v3/search/lucene/", body_mode="json", unwrap=("data",), idempotent=True
)
_LOOKUP_SPEC = RequestSpec(
    "POST", "/api/v3/search/id/", body_mode="json", unwrap=("data",), idempotent=True
)
_COLLECTIONS_SPEC = RequestSpec("GET", "/api/v4/search/collections", unwrap=("result",))
# Billed per submitted string, so neither is marked idempotent: a 409 or 5xx, which the
# server may have processed, is not replayed behind the caller's back.
_MATCH_SPEC = RequestSpec("POST", "/api/v4/search/match", body_mode="json", unwrap=("result",))
_CONSTRUCT_SPEC = RequestSpec(
    "POST", "/api/v4/search/construct", body_mode="json", unwrap=("result",)
)
_MATCH_MAX_ITEMS = 64
_CONSTRUCT_MAX_ITEMS = 10
_QUERY_MAX_LEN = 512

# A bare CVE id used as a search query must be phrase-quoted, or Lucene
# tokenizes it ("CVE", "2021", "44228") and matches far too much.
_BARE_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)


def _billed_queries(queries: Sequence[str], max_items: int) -> list[str]:
    """Check a matcher batch before it is sent and billed.

    The server trims each string and then wants 1..512 characters, so the length is
    counted the same way; the strings themselves go out as given.
    """
    items = list(queries)
    if not 1 <= len(items) <= max_items:
        raise ValueError(
            f"queries must have between 1 and {max_items} entries "
            f"(got {len(items)}); billing is per submitted string."
        )
    for item in items:
        if not 1 <= len(item.strip()) <= _QUERY_MAX_LEN:
            raise ValueError(
                f"each query must be 1 to {_QUERY_MAX_LEN} characters after trimming whitespace"
            )
    return items


def exploit_search_query(query: str, *, lucene: bool = False) -> str:
    """Build the exploit-family Lucene query for a user query.

    A bare CVE id is phrase-quoted so it matches as one token; when ``lucene``
    is true the query is taken as raw Lucene and only wrapped with the
    ``bulletinFamily:exploit`` filter.
    """
    query = query.strip()
    if not query:
        # Reject here, not after wrapping: otherwise "" becomes
        # "bulletinFamily:exploit AND ()", which slips past query()'s non-empty check.
        raise ValueError("query must not be empty")
    if not lucene and _BARE_CVE_RE.match(query):
        query = f'"{query}"'
    return f"bulletinFamily:exploit AND ({query})"


# Compact default projection sent when ``fields`` is omitted: the proven v3
# default field set minus the heavy document fields. ``sourceData`` and
# ``description`` can dominate response size on large result pages, so they are
# opt-in — pass ``fields=["*"]`` for whole documents, or name fields explicitly.
DEFAULT_SEARCH_FIELDS: tuple[str, ...] = (
    "id",
    "title",
    "type",
    "bulletinFamily",
    "cvss",
    "published",
    "modified",
    "lastseen",
    "href",
    "sourceHref",
    "cvelist",
    "vulnStatus",
    "assigned",
)


class AsyncSearch(_base.AsyncBaseResource):
    """Search the Vulners database."""

    async def query(
        self,
        query: str,
        *,
        limit: int = 20,
        offset: int = 0,
        fields: Sequence[str] | NotGiven = not_given,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> AsyncSearchPage[Bulletin]:
        """Search using Lucene query syntax.

        Args:
            query: A Vulners Lucene query (see https://vulners.com/help).
            limit: Maximum number of documents to return in this page.
            offset: Number of documents to skip.
            fields: Restrict the returned fields. When omitted, the compact
                :data:`DEFAULT_SEARCH_FIELDS` projection is requested; the heavy
                document fields (``sourceData``, ``description``) are opt-in —
                pass ``fields=["*"]`` for whole documents or list fields
                explicitly.

        Returns:
            A cursor-aware :class:`AsyncSearchPage` of :class:`Bulletin`;
            ``.total`` is the total match count and iterating the page walks
            further pages up to the 10000-document window.

        Raises:
            SearchWindowExceeded: ``offset`` is at or beyond the 10000-document
                window; use the archive API to page further.
        """
        if not query or not query.strip():
            raise ValueError("query must not be empty")
        if limit < 1:
            raise ValueError(f"limit must be >= 1, got {limit}")
        if offset < 0:
            raise ValueError(f"offset must be >= 0, got {offset}")
        if offset >= SEARCH_WINDOW:
            raise SearchWindowExceeded(
                f"offset must be less than {SEARCH_WINDOW} (got {offset}); the search "
                "window is capped at 10000 documents. Use the archive API to retrieve more."
            )
        size = min(limit, SEARCH_WINDOW - offset)
        body: dict[str, Any] = {"query": query, "size": size, "skip": offset}
        body["fields"] = list(DEFAULT_SEARCH_FIELDS if isinstance(fields, NotGiven) else fields)

        async def _fetch(next_offset: int, next_size: int) -> AsyncSearchPage[Bulletin]:
            return await self.query(
                query, limit=next_size, offset=next_offset, fields=fields, timeout=timeout
            )

        def _build(data: Any) -> AsyncSearchPage[Bulletin]:
            hits = data.get("search", []) if isinstance(data, dict) else []
            rows = [
                construct_bulletin(hit.get("_source", {}))
                for hit in hits
                if isinstance(hit, dict)
            ]
            total = data.get("total") if isinstance(data, dict) else None
            return AsyncSearchPage(
                data=rows, total=total, offset=offset, limit=size, fetch=_fetch
            )

        return await self._request(_SEARCH_SPEC, cast=_build, body=body, timeout=timeout)

    async def aiter_query(
        self,
        query: str,
        *,
        page_size: int = 100,
        fields: Sequence[str] | NotGiven = not_given,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> AsyncIterator[Bulletin]:
        """Iterate every matching :class:`Bulletin`, auto-paginating.

        Fetches pages of ``page_size`` documents and yields their rows lazily,
        stopping at the 10000-document search window.

        Args:
            query: A Vulners Lucene query (see https://vulners.com/help).
            page_size: Number of documents to fetch per underlying page request.
            fields: Restrict the returned fields, as in :meth:`query`. When
                omitted the compact :data:`DEFAULT_SEARCH_FIELDS` projection is
                used; the heavy document fields (``sourceData``, ``description``)
                are opt-in via ``fields=["*"]`` or an explicit list.

        Yields:
            Each matching :class:`Bulletin`, in result order, across every page
            up to the 10000-document search window.
        """
        page = await self.query(query, limit=page_size, offset=0, fields=fields, timeout=timeout)
        while True:
            for row in page.data:
                yield row
            if not page.has_next_page():
                return
            page = await page.next_page()

    async def get_multiple_bulletins(
        self,
        ids: Sequence[str],
        *,
        fields: Sequence[str] | NotGiven = not_given,
        references: bool = False,
    ) -> dict[str, Bulletin]:
        """Fetch several documents by id, keyed by id.

        Args:
            ids: Document ids to fetch (e.g. ``CVE-2021-44228``). The returned
                mapping is keyed by these ids; ids with no matching document are
                absent from the result.
            fields: Restrict the returned fields on each document; the server
                default projection is used when omitted.
            references: When ``True``, also resolve and include documents the
                requested bulletins reference/cross-link (e.g. the exploits and
                advisories tied to a CVE); defaults to ``False``.

        Returns:
            A mapping of id to the family-specific :class:`Bulletin`.
        """
        body: dict[str, Any] = {"id": list(ids), "references": references}
        self._set(body, "fields", fields, list)

        def _cast(data: Any) -> dict[str, Bulletin]:
            docs = data.get("documents", {}) if isinstance(data, dict) else {}
            return {
                key: construct_bulletin(value)
                for key, value in docs.items()
                if isinstance(value, dict)
            }

        return await self._request(_LOOKUP_SPEC, cast=_cast, body=body)

    async def get_bulletin(
        self,
        id: str,
        *,
        fields: Sequence[str] | NotGiven = not_given,
    ) -> Bulletin | None:
        """Fetch a single document by id, or ``None`` if it does not exist.

        Args:
            id: The document id to fetch (e.g. ``CVE-2021-44228``).
            fields: Restrict the returned fields; the server default projection
                is used when omitted.

        Returns:
            The family-specific :class:`Bulletin`, or ``None`` if no document
            matches ``id``.
        """
        body: dict[str, Any] = {"id": [id], "references": False}
        self._set(body, "fields", fields, list)

        def _cast(data: Any) -> Bulletin | None:
            docs = data.get("documents", {}) if isinstance(data, dict) else {}
            raw = docs.get(id)
            return construct_bulletin(raw) if isinstance(raw, dict) else None

        return await self._request(_LOOKUP_SPEC, cast=_cast, body=body)

    async def exploits(
        self,
        query: str,
        *,
        lucene: bool = False,
        limit: int = 20,
        offset: int = 0,
        fields: Sequence[str] | NotGiven = not_given,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> AsyncSearchPage[Bulletin]:
        """Search for public exploits matching a query.

        Restricts a Lucene search to the ``exploit`` bulletin family. A bare
        CVE id (e.g. ``CVE-2021-44228``) is phrase-quoted automatically so it
        matches as a single token.

        Args:
            query: A CVE id, product name, or Lucene fragment.
            lucene: Treat ``query`` as raw Lucene: no CVE auto-quoting, only
                the exploit-family filter is applied around it.
            limit: Maximum number of documents to return in this page.
            offset: Number of documents to skip.
            fields: Restrict the returned fields, as in :meth:`query`.

        Returns:
            A cursor-aware :class:`AsyncSearchPage` of :class:`Bulletin`.

        Raises:
            SearchWindowExceeded: ``offset`` is at or beyond the 10000-document
                window.
        """
        return await self.query(
            exploit_search_query(query, lucene=lucene),
            limit=limit,
            offset=offset,
            fields=fields,
            timeout=timeout,
        )

    async def collections(
        self,
        *,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> Any:
        """List every collection available in Vulners.

        Returns:
            A list of collection descriptors, each with ``type``, ``count``,
            ``description`` and ``last_updated``, sorted by count descending.
        """
        return await self._request(_COLLECTIONS_SPEC, timeout=timeout)

    # -- verb-unified lookups ----------------------------------------------
    # The same endpoints as the ``misc`` resource methods (specs and response
    # handling are shared with that module); surfaced here so every search-ish
    # call is reachable from ``client.search``.

    async def autocomplete(
        self,
        query: str,
        *,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> list[str | list[str]]:
        """Return possible completions for a partial Lucene query.

        Same endpoint as :meth:`AsyncMisc.query_autocomplete`.

        Args:
            query: The partial Lucene query to complete.

        Returns:
            Ordered completions: each element is a completion string, or a
            ``list[str]`` when the server groups several related completions.
        """
        return await self._request(
            _AUTOCOMPLETE, cast=_autocomplete, body={"query": query}, timeout=timeout
        )

    async def suggest(
        self,
        field_name: str,
        *,
        type: Literal["distinct"] = "distinct",
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> Any:
        """Return distinct value suggestions for a document field.

        Same endpoint as :meth:`AsyncMisc.get_suggestion`.

        Args:
            field_name: The document field to suggest values for.
            type: Suggestion type; only ``"distinct"`` is supported.
        """
        body = {"fieldName": field_name, "type": type}
        return await self._request(_SUGGEST, body=body, timeout=timeout)

    async def cpe(
        self,
        product: str,
        *,
        vendor: str | NotGiven = not_given,
        size: int | NotGiven = not_given,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> Any:
        """Search for CPE strings matching a product (and optional vendor).

        Same endpoint as :meth:`AsyncMisc.search_cpe`.

        Args:
            product: Product string to search a CPE for.
            vendor: Optional vendor to narrow the match.
            size: Maximum number of results (0..10000, ``0`` means all).
        """
        body: dict[str, Any] = {"product": product}
        self._set(body, "vendor", vendor)
        self._set(body, "size", size)
        return await self._request(_SEARCH_CPE, body=body, timeout=timeout)

    async def match(
        self,
        queries: Sequence[str],
        *,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> list[dict[str, Any]]:
        """Resolve raw software strings to a version-agnostic CPE and package URLs.

        One entry per input string, in request order:
        ``{"query", "cpe", "purls", "purl_mirrors", "confidence": {"cpe"}}``. ``cpe`` is
        a CPE 2.3 with ``*`` as the version, or ``""`` when nothing matched; each PURL
        is ``{"purl", "confidence"}``.

        Note:
            **Billing is one credit per submitted string**, matched or not. A request
            that fails is not charged.

        Args:
            queries: 1..64 strings, each 1..512 characters after trimming whitespace.
                The service may run with a lower limit; a larger batch then gets
                ``400`` naming the current maximum.

        Raises:
            ValueError: ``queries`` is empty, has more than 64 entries, or an entry is
                blank or longer than 512 characters.
        """
        body = {"queries": _billed_queries(queries, _MATCH_MAX_ITEMS)}
        return await self._request(_MATCH_SPEC, body=body, timeout=timeout)

    async def construct(
        self,
        queries: Sequence[str],
        *,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> list[dict[str, Any]]:
        """Build a full CPE, with the version taken from each raw software string.

        One entry per input string, in request order: ``{"query", "cpe", "purls",
        "purl_mirrors", "constructed_purls", "slots", "confidence": {"cpe",
        "construct"}}``. ``cpe`` is a CPE 2.3 with version (``""`` when nothing was
        built); ``slots`` holds the fields parsed from the string - ``version``,
        ``update``, ``sw_edition``, ``target_sw``, ``target_hw``, ``distro``, ``arch``
        - with ``""`` for each one absent.

        Note:
            **Billing is one credit per submitted string**, built or not. A request
            that fails is not charged.

        Args:
            queries: 1..10 strings, each 1..512 characters after trimming whitespace.
                The service may run with a lower limit; a larger batch then gets
                ``400`` naming the current maximum.

        Raises:
            ValueError: ``queries`` is empty, has more than 10 entries, or an entry is
                blank or longer than 512 characters.
        """
        body = {"queries": _billed_queries(queries, _CONSTRUCT_MAX_ITEMS)}
        return await self._request(_CONSTRUCT_SPEC, body=body, timeout=timeout)

    async def web_vulns(
        self,
        *,
        timeout: float | httpx.Timeout | NotGiven = not_given,
    ) -> Any:
        """Return the Vulners web-application (burp) detection rule set.

        Same endpoint as :meth:`AsyncMisc.get_web_application_rules`.

        Returns:
            The web-application (burp) detection rule set: the software
            signatures used to detect web applications and their known
            vulnerabilities.
        """
        return await self._request(_BURP_RULES, timeout=timeout)


__all__ = ["DEFAULT_SEARCH_FIELDS", "AsyncSearch", "exploit_search_query"]
