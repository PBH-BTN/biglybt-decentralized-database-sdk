:BEP: TBD
:Title: BiglyBT Decentralized Distributed Database (DDB / AzDHT) Wire Protocol
:Version: 1.0
:Last-Modified: 2026-12-30
:Author: Reverse-engineered from BiglyBT source code
:Status: Draft
:Type: Standards Track
:Content-Type: text/x-rst
:Created: 2026-12-30

.. contents:: Table of Contents
   :depth: 3

Abstract
========

This specification defines the complete byte-for-byte wire protocol for
BiglyBT's Decentralized Distributed Database (**DDB**), commonly referred
to as **AzDHT** (historically the Azureus/Vuze DHT). AzDHT is a binary,
big-endian, UDP-based Kademlia DHT layered over **PRUDP** so it can share a
single UDP port with BitTorrent UDP trackers. It supports network isolation,
Vivaldi network coordinates, IP/port-bound SHA-1 Node IDs, MD5-based
anti-spoofing tokens, frequency- and size-based key diversification,
alternative network contact exchange, key blocking, and a chunked data
transfer channel (``ACT_DATA``) for payloads exceeding the 512-byte DHT
value limit.

This document is self-contained and sufficient for a third-party developer
to build a fully interoperable AzDHT/DDB node in any language without
consulting BiglyBT's Java implementation.

Terminology and Conventions
===========================

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in RFC 2119.

All multi-byte integers (``int16``, ``uint16``, ``int32``, ``int64``) and
IEEE-754 floating-point values (``float32``) are encoded in **big-endian
(network byte order)**, matching ``java.io.DataOutputStream`` and
``java.io.DataInputStream``.

Notation used in field tables:

* ``uint8``: unsigned 8-bit integer (1 byte)
* ``int16`` / ``uint16``: signed / unsigned 16-bit big-endian integer (2 bytes)
* ``int32``: signed 32-bit big-endian integer (4 bytes)
* ``int64``: signed 64-bit big-endian integer (8 bytes)
* ``float32``: IEEE-754 single-precision big-endian float (4 bytes)
* ``boolean``: 1-byte value where ``0x00`` is ``false`` and non-zero
  (writers emit ``0x01``) is ``true``
* ``||``: byte-string concatenation

Constants, Bootstrap, and Networks
==================================

Global Transport Limits
-----------------------

* ``PRUDPPacket.MAX_PACKET_SIZE`` = ``8192`` bytes
* ``DHTUDPPacketHelper.PACKET_MAX_BYTES`` = ``1400`` bytes (recommended
  on-wire datagram budget)
* ``PRUDPPacket.DEFAULT_UDP_TIMEOUT`` = ``30000`` ms
* ``DHT.MAX_VALUE_SIZE`` = ``512`` bytes

Bootstrap Hostnames and Default Port
------------------------------------

========================================  ==========================
Constant                                  Value
========================================  ==========================
``Constants.DHT_SEED_ADDRESS_V4``         ``dht.biglybt.com``
``Constants.DHT_SEED_ADDRESS_V6``         ``dht6.biglybt.com``
``Constants.DHT_SEED_ADDRESS_V6_TUNNEL``  ``dht6tunnel.biglybt.com``
``DHTPluginImpl.SEED_PORT``               ``6881`` (UDP)
========================================  ==========================

A public seed can answer ``FIND_NODE`` while ignoring ``PING``. Start with
``FIND_NODE`` and use a returned contact to check the advertised endpoint.
On ``ET_ORIGINATOR_ADDRESS_WRONG``, use the reported endpoint in subsequent
requests while keeping the UDP socket bound.

A dual-stack chat client may bootstrap IPv4 network 4 and IPv6 network 3
independently. Keep routing tables and advertised endpoints separate.
The same logical channel can share its message history and signing
identity across transports. A candidate address from a lookup is not
evidence that the peer has successfully replied to a sync request.

Network IDs (``int32``)
-----------------------

Every packet with ``protocol_version >= 9`` carries a 4-byte ``network`` ID.
Nodes MUST drop or isolate traffic belonging to a different network ID.

=========================  =====  ==================================================
Constant                   Value  Description
=========================  =====  ==================================================
``DHT.NW_MAIN``            ``0``  Deprecated alias for ``NW_AZ_MAIN``
``DHT.NW_AZ_MAIN``         ``0``  Azureus/Vuze legacy IPv4 mainnet
``DHT.NW_AZ_CVS``          ``1``  Azureus/Vuze CVS/beta IPv4 network
*(unused)*                 ``2``  Numbering gap (reserved/unused)
``DHT.NW_AZ_MAIN_V6``      ``3``  Azureus/Vuze IPv6 mainnet
``DHT.NW_BIGLYBT_MAIN``    ``4``  BiglyBT mainnet (enables v55 upload stats trailer)
=========================  =====  ==================================================

Alternative Network Type IDs (``DHTTransportAlternativeNetwork``)
-----------------------------------------------------------------

===================  =====  ===================
Constant             Value  Description
===================  =====  ===================
``AT_MLDHT_IPV4``    ``1``  Mainline DHT (IPv4)
``AT_MLDHT_IPV6``    ``2``  Mainline DHT (IPv6)
``AT_I2P``           ``3``  I2P
``AT_BIGLYBT_IPV4``  ``4``  BiglyBT (IPv4)
``AT_BIGLYBT_IPV6``  ``5``  BiglyBT (IPv6)
``AT_TOR``           ``6``  Tor
===================  =====  ===================

Predefined groups: ``AT_ALL_PUB = { 1, 2, 3, 6 }``,
``AT_ALL_I2P = { 4, 5 }``.

Protocol Versions (``uint8``)
-----------------------------

Active defaults (unless overridden by ``DHT.protocol.version.min``):

* ``PROTOCOL_VERSION_AZ_MAIN`` = ``54``
* ``PROTOCOL_VERSION_AZ_CVS`` = ``54``
* ``PROTOCOL_VERSION_BIGLYBT`` = ``55``
* ``PROTOCOL_VERSION_MIN_AZ`` = ``51``
* ``PROTOCOL_VERSION_MIN_AZ_CVS`` = ``51``
* ``PROTOCOL_VERSION_MIN_BIGLYBT`` = ``51``
* ``PRUDPPacket.getMinimumProtocolVersion(network)`` returns ``51`` for all
  networks by default.

Key version gates affecting wire serialization:

========================================================  =======  ===============================================================
Constant                                                  Version  Wire Change
========================================================  =======  ===============================================================
``PROTOCOL_VERSION_DIV_AND_CONT``                         ``6``    ``has_continuation``, ``diversification_type``, ``diversify[]``
``PROTOCOL_VERSION_ANTI_SPOOF``                           ``7``    ``random_id`` (``int32``) in FIND_NODE reply & STORE request
``PROTOCOL_VERSION_ENCRYPT_TT`` / ``ANTI_SPOOF2``         ``8``    Release 2304
``PROTOCOL_VERSION_FIX_ORIGINATOR`` / ``NETWORKS``        ``9``    ``network`` (``int32``) & ``originator_version`` (``uint8``)
``PROTOCOL_VERSION_VIVALDI``                              ``10``   Vivaldi coords in FIND_NODE reply & PING reply
``PROTOCOL_VERSION_REMOVE_DIST_ADD_VER``                  ``11``   ``value.version`` (``int32``) replaces distance
``PROTOCOL_VERSION_XFER_STATUS``                          ``12``   ``node_status`` (``int32``) in FIND_NODE reply
``PROTOCOL_VERSION_SIZE_ESTIMATE``                        ``13``   ``estimated_dht_size`` (``int32``) in FIND_NODE reply
``PROTOCOL_VERSION_VENDOR_ID`` / ``BLOCK_KEYS``           ``14``   ``vendor_id`` (``uint8``) in headers; key block stats
``PROTOCOL_VERSION_GENERIC_NETPOS``                       ``15``   Tagged Vivaldi list; ``stats_type`` (``int32``) in STATS
``PROTOCOL_VERSION_VIVALDI_FINDVALUE``                    ``16``   Vivaldi coords in FIND_VALUE reply (contacts mode)
``PROTOCOL_VERSION_ANON_VALUES``                          ``17``   Release 3111
``PROTOCOL_VERSION_MORE_STATS``                           ``20``   5 extra ``int64`` fields in STATS reply
``PROTOCOL_VERSION_MORE_NODE_STATUS``                     ``22``   ``node_status`` & ``estimated_dht_size`` in FIND_NODE request
``PROTOCOL_VERSION_LONGER_LIFE``                          ``23``   ``life_hours`` (``uint8``) in ``TransportValue``
``PROTOCOL_VERSION_REPLICATION_CONTROL``                  ``24``   ``replication_control`` (``uint8``); ``ACT_DATA`` key max=255
``PROTOCOL_VERSION_REPLICATION_CONTROL2``                 ``25``   Reserved revision
``PROTOCOL_VERSION_REPLICATION_CONTROL3``                 ``26``   Release 4310
``PROTOCOL_VERSION_RESTRICT_ID_PORTS``                    ``32``   Node ID uses ``port % 1999``
``PROTOCOL_VERSION_RESTRICT_ID_PORTS2``                   ``33``   Node ID uses ``port % 8``
``PROTOCOL_VERSION_RESTRICT_ID3``                         ``50``   IPv4 modulo Node ID scheme (K2=2500, K3=50, K4=5)
``PROTOCOL_VERSION_VIVALDI_OPTIONAL`` / ``PACKET_FLAGS``  ``51``   ``flags`` (``uint8``) in headers; V1 NaN no longer forced
``PROTOCOL_VERSION_ALT_CONTACTS``                         ``52``   Alt contact request/reply in PING
``PROTOCOL_VERSION_PACKET_FLAGS2``                        ``53``   ``flags2`` (``uint8``) in headers
``PROTOCOL_VERSION_PROC_TIME``                            ``54``   ``processing_time`` (``uint16``) in reply header
``PROTOCOL_VERSION_BBT_UPLOAD_STATS``                     ``55``   Optional upload/country stats trailer on ``NW_BIGLYBT_MAIN``
========================================================  =======  ===============================================================

Vendor IDs (``uint8``)
----------------------

* ``VENDOR_ID_AELITIS`` = ``0x00`` (default ``VENDOR_ID_ME``)
* ``VENDOR_ID_ShareNET`` = ``0x01``
* ``VENDOR_ID_NONE`` = ``0xFF``

PRUDP Framing and Packet Headers
================================

Action IDs (``int32``)
----------------------

Action IDs start at ``1024`` to coexist with BitTorrent UDP tracker packets
on the same UDP socket.

============================  ========  ================  ===================================
Constant                      Value     Direction         Packet Type
============================  ========  ================  ===================================
``ACT_REQUEST_PING``          ``1024``  Request           PING request
``ACT_REPLY_PING``            ``1025``  Reply             PING reply
``ACT_REQUEST_STORE``         ``1026``  Request           STORE request
``ACT_REPLY_STORE``           ``1027``  Reply             STORE reply
``ACT_REQUEST_FIND_NODE``     ``1028``  Request           FIND_NODE request
``ACT_REPLY_FIND_NODE``       ``1029``  Reply             FIND_NODE reply
``ACT_REQUEST_FIND_VALUE``    ``1030``  Request           FIND_VALUE request
``ACT_REPLY_FIND_VALUE``      ``1031``  Reply             FIND_VALUE reply
``ACT_REPLY_ERROR``           ``1032``  Reply             ERROR reply
``ACT_REPLY_STATS``           ``1033``  Reply             STATS reply **(NOTE: < request!)**
``ACT_REQUEST_STATS``         ``1034``  Request           STATS request
``ACT_DATA``                  ``1035``  Request (both)    Chunked data transfer
``ACT_REQUEST_KEY_BLOCK``     ``1036``  Request           KEY_BLOCK request
``ACT_REPLY_KEY_BLOCK``       ``1037``  Reply             KEY_BLOCK reply
``ACT_REQUEST_QUERY_STORE``   ``1038``  Request           QUERY_STORE request
``ACT_REPLY_QUERY_STORE``     ``1039``  Reply             QUERY_STORE reply
============================  ========  ================  ===================================

**IMPORTANT**: ``ACT_REPLY_STATS`` (``1033``) is numerically **lower** than
``ACT_REQUEST_STATS`` (``1034``), inverting the even-request/odd-reply
convention used by all other RPC pairs.

``connection_id`` and ``transaction_id``
----------------------------------------

* ``connection_id`` (``int64``): For each new request or transfer, the sender
  MUST generate a 64-bit random value with the most significant bit forced
  to ``1``::

      connection_id = 0x8000000000000000 | random_int64()

  Replies MUST echo the request's ``connection_id`` verbatim.
* ``transaction_id`` (``int32``): Monotonically advancing per-request ID
  (BiglyBT increments ``next_id += rand(1..999)``). Replies echo the
  request's ``transaction_id``.

Request Header Layout (``protocol_version >= 53``)
--------------------------------------------------

Total wire size: **44 bytes** (IPv4) or **56 bytes** (IPv6).

==============  ======  ===========  ==========================  =========================================
Offset (v4/v6)  Size    Type         Field                       Condition / Notes
==============  ======  ===========  ==========================  =========================================
``0``           8       ``int64``    ``connection_id``           Always (MSB = 1)
``8``           4       ``int32``    ``action``                  Always (``1024..1038``)
``12``          4       ``int32``    ``transaction_id``          Always
``16``          1       ``uint8``    ``protocol_version``        Always (``min(local, remote)``)
``17``          1       ``uint8``    ``vendor_id``               If ``protocol_version >= 14`` (``0x00``)
``18``          4       ``int32``    ``network``                 If ``protocol_version >= 9``
``22``          1       ``uint8``    ``originator_version``      If ``protocol_version >= 9`` (sender max)
``23``          7 / 19  ``Address``  ``originator_address``      Always (``len[1] + ip[4|16] + port[2]``)
``30 / 42``     4       ``int32``    ``originator_instance_id``  Always
``34 / 46``     8       ``int64``    ``originator_time``         Always (Unix epoch ms)
``42 / 54``     1       ``uint8``    ``flags``                   If ``protocol_version >= 51``
``43 / 55``     1       ``uint8``    ``flags2``                  If ``protocol_version >= 53``
==============  ======  ===========  ==========================  =========================================

Reply Header Layout (``protocol_version >= 54``)
------------------------------------------------

Notice that in replies, ``action`` and ``transaction_id`` appear **before**
``connection_id``. Total wire size: **30 bytes**.

======  ====  ==========  ======================  ============================================
Offset  Size  Type        Field                   Condition / Notes
======  ====  ==========  ======================  ============================================
``0``   4     ``int32``   ``action``              Always (``1025..1039``)
``4``   4     ``int32``   ``transaction_id``      Always (echoed from request)
``8``   8     ``int64``   ``connection_id``       Always (echoed from request)
``16``  1     ``uint8``   ``protocol_version``    Always
``17``  1     ``uint8``   ``vendor_id``           If ``protocol_version >= 14``
``18``  4     ``int32``   ``network``             If ``protocol_version >= 9``
``22``  4     ``int32``   ``target_instance_id``  Always
``26``  1     ``uint8``   ``flags``               If ``protocol_version >= 51``
``27``  1     ``uint8``   ``flags2``              If ``protocol_version >= 53``
``28``  2     ``uint16``  ``processing_time``     If ``protocol_version >= 54`` (ms; see note)
======  ====  ==========  ======================  ============================================

* ``processing_time``: Elapsed server processing time in milliseconds.
  Implementations SHOULD emit ``0`` if unknown, and clamp any computed
  non-unknown value ``<= 0`` to ``1``.

Header Flags (``flags`` and ``flags2``)
---------------------------------------

* ``flags`` (``uint8``, ``protocol_version >= 51``):

  * ``GF_NONE`` = ``0x00``
  * ``GF_DHT_SLEEPING`` = ``0x01``

* ``flags2`` (``uint8``, ``protocol_version >= 53``):

  Populated from ``VersionCheckClient.getSingleton().getDHTFlags()``
  (``VersionCheckClient.java:749-765``). BiglyBT parses the ASCII decimal
  integer stored under the ``"dht_flags"`` key of the most recent
  version-check reply map and casts it to a single ``byte``. If no valid
  version-check data or ``"dht_flags"`` key is available, it emits
  ``0xFF``. No individual bit constants are defined in the BiglyBT client
  source; third-party implementations SHOULD emit ``0xFF`` unless given a
  server-provisioned value and treat incoming ``flags2`` bytes as opaque.

Serialization Primitives
========================

All RPC payloads are composed from the following ``DHTUDPUtils``
primitives. Let ``proto`` denote the packet's ``protocol_version``.

``serialiseLength(len, max_length)``
------------------------------------

Encodes a non-negative integer length using the narrowest width capable of
representing ``max_length``:

* If ``max_length < 256``: ``uint8`` (1 byte)
* Else if ``max_length < 65536``: ``uint16`` (2 bytes, big-endian)
* Else: ``int32`` (4 bytes, big-endian)

``serialiseByteArray(data, max_length)``
----------------------------------------

::

    serialiseLength(len(data), max_length) || data[0 : len(data)]

``serialiseByteArrayArray(data, max_length)``
---------------------------------------------

::

    serialiseLength(len(data), max_length)
    for item in data:
        serialiseByteArray(item, max_length)

``serialiseAddress(addr)``
--------------------------

::

    serialiseByteArray(ip_bytes, 16) || uint16(port)

* ``ip_bytes`` is 4 bytes (IPv4) or 16 bytes (IPv6).
* Total size: **7 bytes** (IPv4) or **19 bytes** (IPv6).
* Null/unresolved fallback: write the 7-byte sequence
  ``[0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]``.

``serialiseContact(contact)`` / ``serialiseContacts(contacts)``
---------------------------------------------------------------

``Contact`` (9 bytes IPv4 / 21 bytes IPv6):

::

    uint8(contact_type)         # CT_UDP = 1
    uint8(protocol_version)
    serialiseAddress(external_address)

``Contacts``:

::

    serialiseLength(len(contacts), 65535)   # uint16
    for c in contacts:
        serialiseContact(c)

``serialiseAltContact(c)`` / ``serialiseAltContacts(contacts)``
---------------------------------------------------------------

``AltContact``:

::

    uint8(network_type)                     # AT_* constant (1..6)
    uint8(version)
    int16(age)
    serialiseByteArray(bencoded_props, 65535)

``AltContacts``:

::

    serialiseLength(len(contacts), 64)      # uint8
    for c in contacts:
        serialiseAltContact(c)

``serialiseTransportValue(value, skew)``
----------------------------------------

::

    int32(version)                          # if proto >= 11, else 0
    int64(creation_time + skew)             # Unix epoch ms
    serialiseByteArray(value_bytes, 512)    # uint16 len + bytes
    serialiseContact(originator)            # 9 bytes (v4) / 21 bytes (v6)
    uint8(flags & 0xFF)                     # low byte of DHT.FLAG_* only
    if proto >= 23:
        uint8(life_hours)
    if proto >= 24:
        uint8(replication_control)          # 0xFF=default; else hi4=repub_h(1..14), lo4=replicas(0..15)

**Clock skew sign convention**:

* On incoming ``STORE`` requests, receivers adjust ``creation_time`` by
  ``+clock_skew``.
* On outgoing ``FIND_VALUE`` replies, senders adjust ``creation_time`` by
  ``-clock_skew``.

``serialiseTransportValues(values, skew)``:

::

    serialiseLength(len(values), 65535)     # uint16
    for v in values:
        serialiseTransportValue(v, skew)

``serialiseTransportValuesArray(value_sets, skew, max_length)``:

::

    serialiseLength(len(value_sets), max_length)
    for vs in value_sets:
        serialiseTransportValues(vs, skew)

``serialiseVivaldi(reply)``
---------------------------

When ``proto >= 15`` (``PROTOCOL_VERSION_GENERIC_NETPOS``):

::

    uint8(num_entries)
    for each entry:
        uint8(pos_type)         # 0=NONE, 1=VIVALDI_V1, 5=VIVALDI_V2
        uint8(serialized_size)
        byte[serialized_size]

For ``pos_type == 1`` (``VIVALDI_V1``), ``serialized_size`` MUST be ``16``:

::

    float32(x) || float32(y) || float32(h) || float32(error)

If ``proto < 51`` and no ``VIVALDI_V1`` entry is present, BiglyBT appends a
16-byte ``VIVALDI_V1`` entry filled with IEEE-754 ``NaN`` floats.

``serialiseStats(version, stats)``
----------------------------------

1. Seventeen ``int64`` fields (136 bytes total), in exact order:

   1. ``db_values_stored``
   2. ``router_nodes``
   3. ``router_leaves``
   4. ``router_contacts``
   5. ``total_bytes_recv``
   6. ``total_bytes_sent``
   7. ``total_packets_recv``
   8. ``total_packets_sent``
   9. ``total_pings_recv``
   10. ``total_find_nodes_recv``
   11. ``total_find_values_recv``
   12. ``total_stores_recv``
   13. ``avg_bytes_recv``
   14. ``avg_bytes_sent``
   15. ``avg_packets_recv``
   16. ``avg_packets_sent``
   17. ``incoming_requests``

2. ``serialiseByteArray(azversion_with_bracketed_ver, 64)`` (``uint8``
   length + ASCII bytes)
3. ``int64(router_uptime)``
4. ``int32(router_count)``
5. If ``version >= 14``:

   * ``int64(db_keys_blocked)``
   * ``int64(total_key_blocks_recv)``

6. If ``version >= 20``:

   * ``int64(db_key_count)``
   * ``int64(db_value_count)``
   * ``int64(db_store_size)``
   * ``int64(db_key_div_freq_count)``
   * ``int64(db_key_div_size_count)``

``serialiseUploadStats(proto, action)``
---------------------------------------

Applies only when ``network == NW_BIGLYBT_MAIN (4)`` AND ``proto >= 55``.
BiglyBT rate-limits emission to at most once every ``333`` ms.

* When skipped/omitted: single byte ``0xFF``.
* When present (format version ``2``):

  ::

      uint8(0x02)
      float32(total_recv)
      float32(total_sent)
      # Repeated twice: first recv stats, then sent stats
      uint8(count)                  # combined recv+sent max MAX_CC_STATS = 24
      for i in 0 .. count-1:
          byte(cc[0])
          byte(cc[1])
          float32(avg)

  Country-code mapping: I2P = ``"X0"``, Tor = ``"X1"``, any other identifier
  longer than 2 chars = ``"X2"``.

RPC Packet Payloads
===================

All payloads immediately follow the Request header (44/56 bytes) or Reply
header (30 bytes).

PING (``1024`` / ``1025``)
--------------------------

* **Request (``1024``)**:

  ::

      if proto >= 52:
          uint8(alt_req_count)          # max 16
          for i in 0 .. alt_req_count-1:
              uint8(alt_network)
              uint8(alt_count)
      if network == 4 and proto >= 55:
          serialiseUploadStats(proto, 1024)

* **Reply (``1025``)**:

  ::

      if proto >= 10:
          serialiseVivaldi(reply)
      if proto >= 52:
          serialiseAltContacts(alt_contacts)   # capped at 16 when set
      if network == 4 and proto >= 55:
          serialiseUploadStats(proto, 1025)

STORE (``1026`` / ``1027``)
---------------------------

Constants: ``MAX_KEYS_PER_PACKET = 255``, ``MAX_VALUES_PER_KEY = 255``.

* **Request (``1026``)**:

  ::

      if proto >= 7:
          int32(random_id)              # from responder's FIND_NODE reply
      serialiseByteArrayArray(keys, 255)
      serialiseTransportValuesArray(value_sets, skew=0, 255)

* **Reply (``1027``)**:

  ::

      if proto >= 6:
          serialiseByteArray(diversify, 255)   # 1 DT_* byte per stored key
      if network == 4 and proto >= 55:
          # Optional trailer: parse only if remaining bytes > 0
          serialiseUploadStats(proto, 1027)

FIND_NODE (``1028`` / ``1029``)
-------------------------------

Node status constants: ``NODE_STATUS_UNKNOWN = 0xFFFFFFFF`` (``-1``),
``NODE_STATUS_ROUTABLE = 0x00000001``.

* **Request (``1028``)**:

  ::

      serialiseByteArray(target_id, 64)   # uint8 len + bytes
      if proto >= 22:
          int32(node_status)
          int32(estimated_dht_size)
      if network == 4 and proto >= 55:
          # Optional trailer: parse only if remaining bytes > 0
          serialiseUploadStats(proto, 1028)

* **Reply (``1029``)**:

  ::

      if proto >= 7:
          int32(random_id)                # anti-spoof token for caller
      if proto >= 12:
          int32(node_status)
      if proto >= 13:
          int32(estimated_dht_size)
      if proto >= 10:
          serialiseVivaldi(reply)
      serialiseContacts(contacts)

FIND_VALUE (``1030`` / ``1031``)
--------------------------------

* **Request (``1030``)**:

  ::

      serialiseByteArray(key_id, 64)      # uint8 len + bytes
      uint8(flags)
      uint8(maximum_values)               # 0..255

* **Reply (``1031``)**:

  ::

      if proto >= 6:
          boolean(has_continuation)
      boolean(is_value)
      if is_value:
          if proto >= 6:
              uint8(diversification_type) # 1=NONE, 2=FREQ, 3=SIZE
          serialiseTransportValues(values, skew=-clock_skew)
      else:
          serialiseContacts(contacts)
          if proto >= 16:
              serialiseVivaldi(reply)

ERROR (``1032``)
----------------

Error types (``int32``):

* ``ET_UNKNOWN`` = ``0``
* ``ET_ORIGINATOR_ADDRESS_WRONG`` = ``1``
* ``ET_KEY_BLOCKED`` = ``2``

Payload:

::

    int32(error_type)
    if error_type == 1:
        serialiseAddress(originator_address)
    else if error_type == 2:
        serialiseByteArray(key_block_request, 255)
        serialiseByteArray(key_block_signature, 65535)

STATS (``1034`` / ``1033``)
---------------------------

Stats types (``int32``): ``STATS_TYPE_ORIGINAL = 1``,
``STATS_TYPE_NP_VER2 = 2``.

* **Request (``1034``)**:

  ::

      if proto >= 15:
          int32(stats_type)

* **Reply (``1033``)**:

  ::

      if proto >= 15:
          int32(stats_type)
      if proto < 15 or stats_type == 1:
          serialiseStats(proto, original_stats)
      else:
          serialiseByteArray(new_stats, 65535)

KEY_BLOCK (``1036`` / ``1037``)
-------------------------------

* **Request (``1036``)**:

  ::

      int32(random_id)
      serialiseByteArray(key_block_request, 255)
      serialiseByteArray(key_block_signature, 65535)

* **Reply (``1037``)**: Empty payload (30-byte reply header only).

QUERY_STORE (``1038`` / ``1039``)
---------------------------------

* **Request (``1038``)**:

  ::

      uint8(header_length)
      int16(num_keys)
      for i in 0 .. num_keys-1:
          uint8(prefix_length)
          byte[prefix_length] prefix
          int16(num_suffixes)
          for j in 0 .. num_suffixes-1:
              byte[header_length - prefix_length] suffix

* **Reply (``1039``)**:

  ::

      int16(size)
      if size > 0:
          uint8(header_length)
          byte[size] bitmap              # SEE QUIRK #1 BELOW!
          for i in 0 .. size-1:
              if (bitmap[i >> 3] & (0x80 >> (i & 7))) != 0:
                  byte[header_length] entry

  The bitmap MUST be ``size`` bytes long (NOT ``ceil(size / 8)``). Only the
  first ``ceil(size / 8)`` bytes carry packed MSB-first presence bits; the
  remaining trailing bytes are zero-padded.

Node ID Generation and Anti-Spoofing
====================================

Node ID Computation (``DHTUDPUtils.getNodeID``)
-----------------------------------------------

Every contact's 20-byte Node ID is ``SHA-1(key_ascii_bytes)``, where
``key`` is selected as follows (given IP address ``ia``, raw IP bytes
``b[]``, UDP ``port``, and protocol version ``proto``):

1. If ``ia`` is unresolved and its hostname equals ``"dht6.biglybt.com"``:

   ::

       key = "IPv6SeedHack"

2. Else if ``proto >= 50`` (``PROTOCOL_VERSION_RESTRICT_ID3``) and ``ia`` is
   IPv4 (``len(b) == 4``):

   ::

       K2 = 2500; K3 = 50; K4 = 5
       result = port % K4
       result = ((((b[3] & 0xFF) << 8)  | result) % K3)
       result = ((((b[2] & 0xFF) << 16) | result) % K2)
       result =  (((b[1] & 0xFF) << 24) | result)
       result =  (((b[0] & 0xFF) << 32) | result)
       key = decimal_string(result)

3. Else if (``proto >= 50`` and ``ia`` is IPv6) OR ``proto >= 33``:

   ::

       key = ia.host_address + ":" + decimal_string(port % 8)

4. Else if ``proto >= 32``:

   ::

       key = ia.host_address + ":" + decimal_string(port % 1999)

5. Else:

   ::

       key = ia.host_address + ":" + decimal_string(port)

6. Output: ``SHA-1(key.getBytes())`` (20 bytes).

Anti-Spoofing Tokens (``random_id`` / ``spoof_id``)
---------------------------------------------------

Each node generates a local random 16-byte secret ``spoof_key`` on startup.

* **Type 1 (``RANDOM_ID_TYPE1``, on-wire ``int32``)**:

  ::

      data_in = spoof_key.clone()
      for i in 0 .. min(len(ip_bytes), 16)-1:
          data_in[i] ^= ip_bytes[i]       # IP bytes only, no port
      data_out = MD5(data_in)
      random_id = ((data_out[0] & 0xFF) << 24)
                | ((data_out[1] & 0xFF) << 16)
                | ((data_out[2] & 0xFF) << 8)
                |  (data_out[3] & 0xFF)

  Responders include ``random_id`` in ``FIND_NODE`` replies and MUST reject
  ``STORE`` / ``KEY_BLOCK`` requests whose ``random_id`` does not match the
  recomputed token for the sender's IP address.

* **Type 2 (``RANDOM_ID_TYPE2``, internal 8-byte token)**:

  ::

      data_in = spoof_key.clone()
      for i in 0 .. min(len(contact_node_id), 16)-1:
          data_in[i] ^= contact_node_id[i]
      spoof_id2 = MD5(data_in)[0 : 8]

Kademlia Parameters, Storage, and Diversification
=================================================

Default Kademlia Parameters
---------------------------

========================================  ==================
Constant                                  Default
========================================  ==================
``K_DEFAULT``                             ``20``
``B_DEFAULT``                             ``4``
``MAX_REP_PER_NODE_DEFAULT``              ``5``
``SEARCH_CONCURRENCY_DEFAULT``            ``5``
``LOOKUP_CONCURRENCY_DEFAULT``            ``10``
``CACHE_AT_CLOSEST_N_DEFAULT``            ``1``
``ORIGINAL_REPUBLISH_INTERVAL_DEFAULT``   ``8h`` (28800000 ms)
``ORIGINAL_REPUBLISH_OFFSET_DEFAULT``     ``0``
``CACHE_REPUBLISH_INTERVAL_DEFAULT``      ``30m`` (1800000 ms)
``ENCODE_KEYS_DEFAULT``                   ``1`` (SHA-1 encode)
``ENABLE_RANDOM_DEFAULT``                 ``1``
========================================  ==================

Storage Limits
--------------

* ``DHT.MAX_VALUE_SIZE`` = ``512`` bytes
* ``DHTDBImpl.MAX_VALUE_LIFETIME`` = ``72h`` (259200000 ms)
* ``DHTDBImpl.ORIGINAL_REPUBLISH_INTERVAL_GRACE`` = ``1h`` (3600000 ms)
* ``DHTDBImpl.MAX_TOTAL_SIZE`` = ``4194304`` bytes (4 MiB)
* ``DHTDBImpl.MIN_CACHE_EXPIRY_CHECK_INTERVAL`` = ``60000`` ms (1 min)

Value Flags (``DHT.FLAG_*``)
----------------------------

Only the low byte (bits ``0..7``) is serialized on the wire.

==========================  ==========  ==========
Flag                        Value       On Wire?
==========================  ==========  ==========
``FLAG_NONE`` / ``SINGLE``  ``0x0000``  Yes
``FLAG_DOWNLOADING``        ``0x0001``  Yes
``FLAG_SEEDING``            ``0x0002``  Yes
``FLAG_MULTI_VALUE``        ``0x0004``  Yes
``FLAG_STATS``              ``0x0008``  Yes
``FLAG_ANON``               ``0x0010``  Yes
``FLAG_PRECIOUS``           ``0x0020``  Yes
``FLAG_BRIDGED``            ``0x0040``  Yes
``FLAG_PUT_AND_FORGET``     ``0x0100``  No (local)
``FLAG_OBFUSCATE_LOOKUP``   ``0x0200``  No (local)
``FLAG_LOOKUP_FOR_STORE``   ``0x0400``  No (local)
``FLAG_HIGH_PRIORITY``      ``0x0800``  No (local)
==========================  ==========  ==========

Diversification
---------------

Diversification types (``uint8``):

* ``DT_NONE`` = ``1``
* ``DT_FREQUENCY`` = ``2``
* ``DT_SIZE`` = ``3``

Thresholds: ``DIV_WIDTH = 10``, ``DIV_FRAG_GET_SIZE = 2``,
``DIV_EXPIRY_MIN = 48h``, ``DIV_EXPIRY_RAND = 24h``,
``LOCAL_DIVERSIFICATION_SIZE_LIMIT = 32768`` bytes,
``LOCAL_DIVERSIFICATION_ENTRIES_LIMIT = 2048``,
``LOCAL_DIVERSIFICATION_READS_PER_MIN = 30`` (over ``3`` samples).

Key derivation formula::

    diversified_key = SHA-1(key_in || uint8(offset))   # offset in 0..9

* ``DT_FREQUENCY``: PUT stores to all ``10`` offsets; GET picks ``1``
  random offset.
* ``DT_SIZE``: PUT stores to ``2`` distinct persisted random offsets
  (``fixed_put_offsets``); GET picks ``2`` random offsets (or all ``10``
  if ``exhaustive``).

DDB Key Derivation (``DDBaseHelpers``)
--------------------------------------

* Application key encoding (``DDBaseHelpers.encode``):

  * ``byte[]`` -> raw bytes
  * ``String`` -> UTF-8 bytes
  * Boxed Java primitives (``Byte``, ``Short``, ``Integer``, ``Long``,
    ``Float``, ``Double``, ``Boolean``) -> rejected
  * Other objects -> Java ``ObjectOutputStream`` serialization

* DHT key encoding (``DHTControlImpl.encodeKey``): when
  ``encode_keys == 1`` (default), compute ``SHA-1(key_bytes)`` (20 bytes).
* Transfer type key (``DDBaseHelpers.getKey``): map BiglyBT class name to
  its legacy Azureus class name via ``xfer_migration`` (e.g.,
  ``com.biglybt.pifimpl.local.ddb.DDBaseTTTorrent`` ->
  ``org.gudy.azureus2.pluginsimpl.local.ddb.DDBaseTTTorrent``), then
  compute ``SHA-1(legacy_class_name.getBytes())``.

Chunked Data Transfer (``DHTUDPPacketData``, ``ACT_DATA = 1035``)
=================================================================

``DHTUDPPacketData`` extends ``DHTUDPPacketRequest`` and **ALWAYS** uses
the Request header (44 bytes IPv4 / 56 bytes IPv6) in **both** directions.

Packet types (``uint8``):

* ``PT_READ_REQUEST`` = ``0x00``
* ``PT_READ_REPLY`` = ``0x01``
* ``PT_WRITE_REQUEST`` = ``0x02``
* ``PT_WRITE_REPLY`` = ``0x03``

For a ``call()``, the caller writes a request and the remote peer writes
the result back as a separate ``PT_WRITE_REQUEST``. Each direction can
have multiple fragments. Use one ``connection_id`` for all fragments of a
write and a separate ``transaction_id`` per datagram. Allocate a fresh
``connection_id`` for the reverse write. A receiver that groups fragments
by connection cannot reassemble a write if its ID changes mid-transfer.

``PT_WRITE_REPLY`` acknowledges a received byte
range and may carry a nonzero ``length`` with empty ``data``. Match the
reverse write to the pending call by remote endpoint, ``transfer_key``
and per-call ``key``. Deliver the result once the payload is complete.
A ``read()`` still receives its data in ``PT_READ_REPLY``.

Payload (immediately after Request header with ``action = 1035``):

==================  =======  =========================  ==============================================
Field               Size     Type                       Notes
==================  =======  =========================  ==============================================
``packet_type``     1        ``uint8``                  ``0x00..0x03``
``transfer_key``    1 + len  ``ByteArray(max=64)``      Handler ID (typically 20-byte SHA-1)
``key``             1 + len  ``ByteArray(max=255|64)``  ``max=255`` if ``proto >= 24``, else ``64``
``start_position``  4        ``int32``                  Byte offset in full payload
``length``          4        ``int32``                  Chunk byte length
``total_length``    4        ``int32``                  Total payload byte length
``data``            2 + len  ``ByteArray(max=65535)``   Slices ``data[start_position : start+length]``
==================  =======  =========================  ==============================================

Limits:

* ``DHTUDPPacketData.MAX_DATA_SIZE`` =
  ``1400 - 26 - 1 - 21 - 21 - 14`` = ``1317`` bytes
* ``DHTTransferHandler.MAX_TRANSFER_QUEUE_BYTES`` = ``8388608`` (8 MiB)

Implementation Quirks and Interoperability Traps
================================================

Implementers MUST account for the following behaviors verified in BiglyBT:

1. **``QueryStorage`` bitmap precedence bug**:
   ``DHTUDPPacketReplyQueryStorage.java`` allocates
   ``new byte[size + 7/8]``. Because ``/`` binds tighter than ``+``,
   ``7/8`` evaluates to ``0``. The wire bitmap is therefore **``size``
   bytes long**, not ``ceil(size / 8)``. Only the first ``ceil(size / 8)``
   bytes hold MSB-first presence bits; remaining bytes are zero.
2. **Inverted ``STATS`` action IDs**:
   ``ACT_REPLY_STATS`` (``1033``) is lower than ``ACT_REQUEST_STATS``
   (``1034``).
3. **Header-size constant undercounts**:
   BiglyBT's ``DHTUDPPacketRequest.DHT_HEADER_SIZE`` (``43``) omits
   ``vendor_id`` (actual: ``44`` IPv4 / ``56`` IPv6).
   ``DHTUDPPacketReply.DHT_HEADER_SIZE`` (``26``) omits ``vendor_id`` and
   counts ``network`` as 1 byte instead of 4 (actual: ``30``).
4. **``DHTUDPPacketData`` bidirectional Request header**:
   Both request and reply packets with ``action = 1035`` use the Request
   header format, never the Reply header format.
5. **``flags2`` opaque byte**:
   Sourced from ``VersionCheckClient.getDHTFlags()`` (ASCII integer under
   ``"dht_flags"`` in version-check reply); defaults to ``0xFF``.
6. **Optional v55 ``upload_stats`` trailers**:
   On ``NW_BIGLYBT_MAIN (4)`` with ``proto >= 55``, ``FIND_NODE`` requests
   and ``STORE`` replies include the ``upload_stats`` trailer only if
   remaining unread bytes are available (``is.available() > 0``).
7. **Clock-skew sign convention**:
   ``STORE`` receive adds ``+clock_skew``; ``FIND_VALUE`` reply send
   subtracts ``-clock_skew``.
8. **``processing_time`` clamping**:
   ``0`` means unknown; measured values ``<= 0`` are clamped to ``1``.
9. **``IPv6SeedHack`` Node ID exception**:
   An unresolved ``dht6.biglybt.com`` address hashes the literal string
   ``"IPv6SeedHack"`` instead of ``ip:port``.
10. **Local-only ``DHT.FLAG_*`` bits**:
    Bits ``0x0100..0x0800`` are never transmitted; only the low byte is
    serialized.

References
==========

* BiglyBT source tree: ``com.biglybt.core.dht.*``,
  ``com.biglybt.net.udp.uc.PRUDPPacket``,
  ``com.biglybt.core.versioncheck.VersionCheckClient``,
  ``com.biglybt.plugin.dht.impl.*``,
  ``com.biglybt.pifimpl.local.ddb.*``
* RFC 2119: *Key words for use in RFCs to Indicate Requirement Levels*
* BEP-5: *DHT Protocol* (Mainline DHT; distinct protocol, interoperates
  only via ``DHTTransportAlternativeNetwork`` IDs ``1`` and ``2``)
