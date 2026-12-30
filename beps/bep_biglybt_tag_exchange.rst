BEP: draft
Title: BiglyBT Decentralized Swarm Tag Exchange (RCM Association Records)
Version: 1.0
Last-Modified: 2026-12-30
Author: BiglyBT Reverse-Engineering Specification
Status: Informational
Type: Informational
Content-Type: text/x-rst
Created: 2026-12-30


Abstract
========

This document specifies the wire format and protocol behavior of BiglyBT's
decentralized swarm tag exchange and sharing mechanism, implemented via
Related Content Manager (``RelatedContentManager``) association records in the
BiglyBT DHT. No BitTorrent peer-wire extension message exists for tag exchange;
all swarm tag propagation occurs inside ``az:rcm:assoc:`` DHT records.


Key Words
=========

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in RFC 2119.


1. DHT Key Format and Operation Flags
=====================================

For a source torrent (``from_download``) with 20-byte ``infohash``:

.. code-block:: text

   dht_key = ("az:rcm:assoc:" || UPPER_HEX(infohash)).getBytes("UTF-8")

* Prefix ``"az:rcm:assoc:"`` is 13 ASCII bytes.
* ``UPPER_HEX(infohash)`` is 40 uppercase hexadecimal ASCII characters.
* Total raw key length is **53 bytes** (subsequently hashed by the DHT layer).

DHT operation flags:

* **Write**: ``DHTPlugin.FLAG_ANON`` (``0x0010``).
* **Read**: ``DHTPlugin.FLAG_SINGLE_VALUE`` (``0x0000``).


2. Constants and Limits
=======================

Verified against BiglyBT ``RelatedContentManager.java`` and
``RelatedContent.java``:

+-------------------------+--------+------------------------------------------+
| Constant                | Value  | Description                              |
+=========================+========+==========================================+
| ``MAX_TITLE_LENGTH``    | ``80`` | Maximum character length of title ``d``. |
+-------------------------+--------+------------------------------------------+
| ``MAX_TAG_LENGTH``      | ``20`` | Maximum UTF-8 byte length per tag.       |
+-------------------------+--------+------------------------------------------+
| ``MAX_TAGS_TOTAL_LENGTH``| ``64``| Maximum total byte length of encoded     |
|                         |        | tag blob (``m`` or ``g``).               |
+-------------------------+--------+------------------------------------------+
| ``VERSION_INITIAL``     | ``0``  | Initial record schema version (default). |
+-------------------------+--------+------------------------------------------+
| ``VERSION_BETTER_SCRAPE``| ``1`` | Record includes aggregate scrape counts. |
+-------------------------+--------+------------------------------------------+
| ``NET_PUBLIC``          |``0x01``| Public network bitmask flag.             |
+-------------------------+--------+------------------------------------------+
| ``NET_I2P``             |``0x02``| I2P network bitmask flag.                |
+-------------------------+--------+------------------------------------------+
| ``NET_TOR``             |``0x04``| Tor network bitmask flag.                |
+-------------------------+--------+------------------------------------------+


3. Bencode Association Record Schema
====================================

Each DHT value under ``az:rcm:assoc:<FROM_HASH>`` is a Bencoded dictionary
representing a directed association from ``from_download`` (the key hash) to a
related torrent ``to_download``:

+-------+--------------+---------------+--------------------------------------+
| Key   | Type         | Presence      | Semantics                            |
+=======+==============+===============+======================================+
| ``d`` | Byte String  | Required      | Related torrent title (UTF-8),       |
|       | (UTF-8)      |               | truncated to ``MAX_TITLE_LENGTH``    |
|       |              |               | (80 chars).                          |
+-------+--------------+---------------+--------------------------------------+
| ``r`` | Integer      | Required      | Random int ``abs(rand % 1000)`` used |
|       |              |               | for deduplication key                |
|       |              |               | ``title + " % " + rand``.            |
+-------+--------------+---------------+--------------------------------------+
| ``h`` | Byte String  | XOR ``t``     | 20-byte target infohash (present     |
|       | (20 bytes)   |               | when ``tracker == null``).           |
+-------+--------------+---------------+--------------------------------------+
| ``t`` | Byte String  | XOR ``h``     | Target tracker host (present when    |
|       | (UTF-8)      |               | ``tracker != null``).                |
+-------+--------------+---------------+--------------------------------------+
| ``p`` | Integer      | Optional      | Torrent creation date in whole hours |
|       |              | (level 0)     | (``creationDate / 3600``), if ``>0``.|
+-------+--------------+---------------+--------------------------------------+
| ``v`` | Integer      | Optional      | Schema version: ``0`` =              |
|       |              |               | ``VERSION_INITIAL`` (omitted),       |
|       |              |               | ``1`` = ``VERSION_BETTER_SCRAPE``.   |
+-------+--------------+---------------+--------------------------------------+
| ``l`` | Integer      | Optional      | Leecher count, if ``> 0``.           |
+-------+--------------+---------------+--------------------------------------+
| ``z`` | Integer      | Optional      | Seed count, if ``> 0``.              |
+-------+--------------+---------------+--------------------------------------+
| ``s`` | Integer      | Optional      | Total torrent size in bytes, if      |
|       |              |               | ``!= 0``.                            |
+-------+--------------+---------------+--------------------------------------+
| ``k`` | Byte String  | Optional      | Secondary RCM tracker lookup keys.   |
|       |              |               | Decoders MUST ignore if              |
|       |              |               | ``length % 4 != 0``.                 |
+-------+--------------+---------------+--------------------------------------+
| ``w`` | Byte String  | Optional      | Secondary RCM web-seed lookup keys.  |
|       |              |               | Decoders MUST ignore if              |
|       |              |               | ``length % 4 != 0``.                 |
+-------+--------------+---------------+--------------------------------------+
| ``g`` | Byte String  | Optional      | Binary length-prefixed tag blob for  |
|       |              |               | the **target** torrent               |
|       |              |               | (``to_download``).                   |
+-------+--------------+---------------+--------------------------------------+
| ``m`` | Byte String  | Optional      | Binary length-prefixed tag blob for  |
|       |              |               | the **source** torrent               |
|       |              |               | (``from_download``, i.e. key hash).  |
+-------+--------------+---------------+--------------------------------------+
| ``b`` | Integer      | Optional      | Publisher bucket                     |
|       |              | (with ``m``)  | (``from_info.getRand() % 100``).     |
+-------+--------------+---------------+--------------------------------------+
| ``o`` | Integer      | Optional      | Network bitmask byte (``nets &       |
|       |              |               | 0xff``) combining ``NET_PUBLIC``     |
|       |              |               | (``0x01``), ``NET_I2P`` (``0x02``),  |
|       |              |               | and ``NET_TOR`` (``0x04``). Omitted  |
|       |              |               | when equal to ``NET_PUBLIC`` only.   |
+-------+--------------+---------------+--------------------------------------+


4. Binary Tag List Encoding (``"m"`` and ``"g"``)
=================================================

To fit multiple tags compactly within DHT record size budgets, tag blobs use
concatenated unsigned-byte length-prefixed UTF-8 strings:

.. code-block:: text

   blob := ( uint8(L_i) || utf8_bytes_i )*
   where 0 <= L_i <= MAX_TAG_LENGTH (20)
   and   len(blob) <= MAX_TAGS_TOTAL_LENGTH (64)

4.1. Encoding Rules
-------------------

1. Lowercase each tag string.
2. Randomly shuffle the candidate tag list before encoding so that repeated
   publishes give different tags a chance to survive the 64-byte budget.
3. For each tag, apply ``truncateTag(tag)``:
   a. If character length ``> MAX_TAG_LENGTH`` (20), truncate to 20 chars.
   b. While UTF-8 byte length ``> MAX_TAG_LENGTH`` (20), remove the last char.
4. Let ``tb_len`` be the UTF-8 byte length. If remaining buffer space
   ``rem < tb_len + 1``, stop encoding immediately (``break``).
5. Write 1-byte length ``(byte) tb_len`` followed by the ``tb_len`` UTF-8 bytes.
6. If zero bytes were written, omit the ``"m"`` or ``"g"`` key from the dict.

4.2. Decoding Rules
-------------------

1. Iterate while ``pos < bytes.length``.
2. Read unsigned byte ``tag_len = bytes[pos++] & 0xff``.
3. If ``tag_len > MAX_TAG_LENGTH`` (20), abort decoding immediately and return
   any tags decoded so far.
4. Decode ``tag_len`` bytes starting at ``pos`` as UTF-8 and advance
   ``pos += tag_len``.


5. Synthetic Internal Tags
==========================

BiglyBT injects synthetic internal tags delimited by leading and trailing
underscores (``tag.startsWith("_") && tag.endsWith("_")``) to encode torrent
metadata inside the same tag transport:

* Verified in ``RelatedContentManager.java``:
  * ``"_hybrid_"`` — hybrid BitTorrent v1/v2 torrent indicator.
  * ``"_v2_"`` — BitTorrent v2 torrent indicator.
* Documented in reverse-engineering notes (network indicators):
  * ``"_i2p_"`` — I2P network indicator.
  * ``"_tor_"`` — Tor network indicator.

When persisting discovered swarm tags locally into
``DownloadManagerState.AT_SWARM_TAGS`` (capped at **16** tags), receivers MUST
filter out synthetic tags matching ``startsWith("_") && endsWith("_")`` so they
are not presented as user-defined swarm tags.


6. Probabilistic Publish Throttling
===================================

Before issuing a DHT ``put`` for ``az:rcm:assoc:<FROM_HASH>``, a publisher
MUST first perform a ``DHTPlugin.FLAG_SINGLE_VALUE`` lookup on the same key
(``max_hits = 30``, timeout ``30,000 ms``) to count existing records (``hits``)
and detect whether the key is DHT-diversified (``diversified``).

The publish decision uses a tag-aware cutoff ``f_cutoff``:

.. code-block:: text

   f_cutoff = (my_tags.size() > 0) ? 20 : 10

   if (diversified || hits >= f_cutoff):
       do_publish = false
   else if (hits <= f_cutoff / 2):
       do_publish = true
   else:
       do_publish = (rand_int(0, hits - (f_cutoff / 2)) == 0)

Records carrying source tags (``my_tags.size() > 0``) receive a higher cutoff
(``20`` vs ``10``) to prioritize tag-bearing entries while probabilistically
suppressing write storms on popular torrents.


7. Discovery and Aggregation Rules
==================================

1. Receivers deduplicate incoming association entries using the composite key
   ``title + " % " + rand``.
2. When ``l`` and/or ``z`` are present, receivers pack them into a 32-bit
   integer: ``seeds_leechers = (seeds << 16) | (leechers & 0xffff)`` (or
   ``-1`` if both are absent).
3. If ``o`` is omitted, receivers MUST default the network mask to
   ``NET_PUBLIC`` (``0x01``).
4. Discovered non-synthetic tags from ``m`` (when matching the queried source
   hash) and ``g`` are merged into the local download's ``AT_SWARM_TAGS`` list,
   capped at 16 entries.


Copyright
=========

This document is placed in the public domain.
