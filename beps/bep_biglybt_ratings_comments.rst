BEP: draft
Title: BiglyBT Decentralized Torrent Ratings and Per-Torrent Comment Channels
Version: 1.0
Last-Modified: 2026-12-30
Author: BiglyBT Reverse-Engineering Specification
Status: Informational
Type: Informational
Content-Type: text/x-rst
Created: 2026-12-30


Abstract
========

This document specifies the wire formats, key derivation rules, DHT flags,
aggregation semantics, and cross-posting conventions used by BiglyBT for:

1. Decentralized torrent ratings and short rating comments (``azrating`` v1.9)
   stored in the BiglyBT Distributed Database (DDB/DHT).
2. Per-torrent decentralized comment channels built on ``azmsgsync``
   (``BuddyPluginBeta``), including structured cross-posting from ratings.
3. The local-only user comment attribute (not transmitted on the wire).


Key Words
=========

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in RFC 2119.


1. Decentralized Torrent Ratings (``azrating``)
===============================================

BiglyBT stores per-torrent ratings and attached short comments as anonymous
single-value entries in the BiglyBT DDB/DHT. There is NO BitTorrent peer-wire
message for exchanging ratings.

1.1. Key Derivation
-------------------

For a given 20-byte BitTorrent v1 ``infohash``:

.. code-block:: text

   raw_key = infohash[0..19] || ".rating"

* ``raw_key`` is 27 bytes long: the 20 raw bytes of ``infohash`` followed by the
  7 ASCII bytes ``0x2e 0x72 0x61 0x74 0x69 0x6e 0x67`` (``".rating"``).
* The DDB/DHT layer hashes ``raw_key`` using SHA-1 to derive the DHT routing
  key.

1.2. Value Encoding
-------------------

The DHT value payload is a Bencoded dictionary containing the following keys:

+-------+---------------------+-----------------------------------------------+
| Key   | Bencode Type        | Semantics                                     |
+=======+=====================+===============================================+
| ``s`` | Integer             | Score in range ``1..5`` (``MAX_SCORE = 5``).  |
|       |                     | A value of ``0`` means unrated and MUST NOT   |
|       |                     | be published to the DHT.                      |
+-------+---------------------+-----------------------------------------------+
| ``n`` | Byte String (UTF-8) | Optional reviewer nickname. MUST be an empty  |
|       |                     | byte string ``""`` when ``c`` is empty.       |
|       |                     | Default display value when omitted or empty   |
|       |                     | is ``"Anonymous"``.                           |
+-------+---------------------+-----------------------------------------------+
| ``c`` | Byte String (UTF-8) | Optional short comment text. UI soft cap is   |
|       |                     | approximately 150 characters. Total DDB value |
|       |                     | size MUST NOT exceed **509 bytes**.           |
+-------+---------------------+-----------------------------------------------+

Example (canonical Bencode before framing):

.. code-block:: text

   d1:c17:Clean, fast seed.1:n9:Anonymous1:si5ee

1.3. DHT Storage Flags and Size Limits
--------------------------------------

* **Write flags**: ``FL_ANON`` maps to
  ``DHT.FLAG_SINGLE_VALUE | DHT.FLAG_ANON`` = ``0x0010``.
* **Size limit**: The Bencoded value payload MUST be ``<= 509`` bytes to satisfy
  the BiglyBT DDB storage constraint.
* **Republish intervals**:
  * Original (self-published) entries: every **8 hours**.
  * Cached (replicated) entries: every **30 minutes**.

1.4. Aggregation and Display Rules
----------------------------------

When aggregating ratings retrieved from the DHT for an ``infohash``:

1. Ignore any entry where ``s <= 0`` or ``s > 5``.
2. Compute the arithmetic mean of all remaining ``s`` values.
3. For display, truncate (do not round) the mean to **1 decimal place**.

1.5. Network Selection (Public vs. I2P)
---------------------------------------

* **Writes**: When publishing a rating for a download, implementations write to
  all active DDB instances associated with that download (e.g., Public and I2P).
* **Reads**: Rating lookups prefer the ``AT_PUBLIC`` network when available.


2. Per-Torrent Comment Channels (``azmsgsync``)
===============================================

In addition to the short ``"c"`` comment inside ``azrating``, BiglyBT provides
threaded, multi-user torrent discussion rooms via ``BuddyPluginBeta`` over
``azmsgsync``.

2.1. Channel Key Format
-----------------------

The channel key is derived by ``BuddyPluginUtils.getChatKey(Torrent)``:

.. code-block:: text

   channel_key = "Download: " || torrent_name || " {" || UPPER_HEX(infohash) || "}"

* ``UPPER_HEX(infohash)`` is the 40-character uppercase hexadecimal encoding of
  the 20-byte infohash.
* For **private torrents** (where the torrent info dict has ``private = 1``),
  the channel key MUST be ``null`` and no per-torrent chat channel is created.

2.2. Cross-Posting Format from Ratings
--------------------------------------

When a user publishes a rating via ``azrating``, BiglyBT cross-posts a summary
message into the corresponding per-torrent ``azmsgsync`` channel:

* **Message text**:
  * Without comment: ``"Rating: <score>"``
  * With comment: ``"Rating: <score>, <comment>"``
* **Message flags dictionary**: ``{"o": 1}``

2.3. Origin Flag (``"o"``) Registry
-----------------------------------

The integer ``"o"`` field inside the ``azmsgsync`` message flags dictionary
identifies the originating subsystem:

+-------+-------------+--------------------------------------------------+
| Value | Identifier  | Meaning                                          |
+=======+=============+==================================================+
| ``0`` | ``user``    | Interactive message authored directly by a user. |
+-------+-------------+--------------------------------------------------+
| ``1`` | ``ratings`` | Cross-posted rating/comment from ``azrating``.   |
+-------+-------------+--------------------------------------------------+
| ``2`` | ``seed_req``| Automated or user-triggered seed request.        |
+-------+-------------+--------------------------------------------------+
| ``3`` | ``subs``    | Subscription-originated notification.            |
+-------+-------------+--------------------------------------------------+
| ``4`` | ``search``  | Search-originated message.                       |
+-------+-------------+--------------------------------------------------+


3. Local-Only User Comment
==========================

BiglyBT also maintains a private, local-only comment stored under download state
attribute ``DownloadManagerState.AT_USER_COMMENT = "comment"``. Implementations
MUST NOT publish this attribute to the DHT, ``azmsgsync``, or any peer-wire
protocol.


4. Security and Privacy Considerations
======================================

* Publishing ratings with ``FLAG_ANON = 0x0010`` obscures direct linkage to
  the publishing node, though timing correlation and nickname reuse (``"n"``)
  can still reveal identity.
* Per-torrent ``azmsgsync`` channels MUST be disabled for private torrents to
  avoid leaking torrent names and infohashes outside private tracker swarms.
* Consumers MUST validate UTF-8 decoding, enforce the 509-byte DDB value limit
  on ``azrating``, and sanitize untrusted comment strings before UI rendering.


Copyright
=========

This document is placed in the public domain.
