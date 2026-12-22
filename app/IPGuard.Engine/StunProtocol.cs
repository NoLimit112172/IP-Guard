using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace IPGuard.Engine;

public sealed record StunParseResult(bool Ok, string Status, string Error, string? MappedIp, int? MappedPort);

/// <summary>
/// Pure C# RFC 8489 STUN Binding Request / Response codec + Clash Verge UDP 19302 reject matcher.
/// Faithful port of reference/probe-stun.mjs with zero Node.js dependency.
/// </summary>
public static partial class StunProtocol
{
    public const uint MagicCookie = 0x2112A442;
    public const ushort BindingRequestType = 0x0001;
    public const ushort BindingSuccessResponseType = 0x0101;
    public const ushort AttrMappedAddress = 0x0001;
    public const ushort AttrXorMappedAddress = 0x0020;

    public static byte[] BuildBindingRequest(byte[]? explicitTransactionId = null)
    {
        var req = new byte[20];
        BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(0, 2), BindingRequestType);
        BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(2, 2), 0); // body length 0
        BinaryPrimitives.WriteUInt32BigEndian(req.AsSpan(4, 4), MagicCookie);

        if (explicitTransactionId is not null)
        {
            if (explicitTransactionId.Length != 12)
                throw new ArgumentException("STUN transaction ID must be exactly 12 bytes.", nameof(explicitTransactionId));
            explicitTransactionId.CopyTo(req.AsSpan(8, 12));
        }
        else
        {
            RandomNumberGenerator.Fill(req.AsSpan(8, 12));
        }
        return req;
    }

    public static StunParseResult ParseBindingResponse(ReadOnlySpan<byte> msg, ReadOnlySpan<byte> expectedTransactionId)
    {
        if (msg.Length < 20 || expectedTransactionId.Length != 12)
            return Unknown("invalid-response");

        if (BinaryPrimitives.ReadUInt16BigEndian(msg[..2]) != BindingSuccessResponseType)
            return Unknown("invalid-response");

        if (BinaryPrimitives.ReadUInt32BigEndian(msg.Slice(4, 4)) != MagicCookie)
            return Unknown("invalid-response");

        if (!msg.Slice(8, 12).SequenceEqual(expectedTransactionId))
            return Unknown("invalid-response");

        ushort bodyLength = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(2, 2));
        if ((bodyLength % 4) != 0 || bodyLength != msg.Length - 20)
            return Unknown("invalid-length");

        (string Ip, int Port)? plain = null;
        (string Ip, int Port)? xor = null;

        int pos = 20;
        while (pos < msg.Length)
        {
            if (pos + 4 > msg.Length)
                return Unknown("truncated-attribute");

            ushort attrType = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(pos, 2));
            ushort attrLen = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(pos + 2, 2));
            int end = pos + 4 + attrLen;
            int paddedNext = end + ((4 - (attrLen % 4)) % 4);
            if (paddedNext > msg.Length)
                return Unknown("truncated-attribute");

            if (attrType is AttrMappedAddress or AttrXorMappedAddress)
            {
                var value = msg.Slice(pos + 4, attrLen);
                ReadOnlySpan<byte> xorMask = attrType == AttrXorMappedAddress ? msg.Slice(4, 16) : ReadOnlySpan<byte>.Empty;
                var parsed = ReadAddress(value, xorMask);
                if (parsed is null)
                    return Unknown("invalid-mapping");

                if (attrType == AttrXorMappedAddress) xor ??= parsed;
                else plain ??= parsed;
            }

            pos = paddedNext;
        }

        var chosen = xor ?? plain;
        return chosen.HasValue
            ? new StunParseResult(true, "ok", string.Empty, chosen.Value.Ip, chosen.Value.Port)
            : Unknown("missing-mapping");
    }

    /// <summary>
    /// Helper to synthesize a valid RFC 8489 Binding Success Response for offline tests.
    /// </summary>
    public static byte[] BuildSyntheticBindingResponse(ReadOnlySpan<byte> transactionId, IPAddress address, int port, bool useXorMapped = true)
    {
        if (transactionId.Length != 12)
            throw new ArgumentException("Transaction ID must be 12 bytes.", nameof(transactionId));

        byte[] ipBytes = address.GetAddressBytes();
        bool isV4 = ipBytes.Length == 4;
        byte family = isV4 ? (byte)1 : (byte)2;
        int attrBodyLen = 4 + ipBytes.Length;
        int totalLen = 20 + 4 + attrBodyLen;

        var msg = new byte[totalLen];
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(0, 2), BindingSuccessResponseType);
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(2, 2), (ushort)(4 + attrBodyLen));
        BinaryPrimitives.WriteUInt32BigEndian(msg.AsSpan(4, 4), MagicCookie);
        transactionId.CopyTo(msg.AsSpan(8, 12));

        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(20, 2), useXorMapped ? AttrXorMappedAddress : AttrMappedAddress);
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(22, 2), (ushort)attrBodyLen);
        msg[24] = 0;
        msg[25] = family;

        ushort encodedPort = useXorMapped ? (ushort)(port ^ (MagicCookie >> 16)) : (ushort)port;
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(26, 2), encodedPort);

        var xorMask = msg.AsSpan(4, 16);
        for (int i = 0; i < ipBytes.Length; i++)
        {
            msg[28 + i] = useXorMapped ? (byte)(ipBytes[i] ^ xorMask[i]) : ipBytes[i];
        }
        return msg;
    }

    [GeneratedRegex(@"^\[UDP\] [\d.]+:(\d+)\(([^)]+)\) --> (\S+):19302 ", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClashUdpLogRegex();

    /// <summary>
    /// Correlates a single Clash Verge / mihomo routing log line to our exact UDP source port, STUN destination, and REJECT decision.
    /// Never persists raw logs.
    /// </summary>
    public static bool MatchesClashReject(string? logPayload, int sourcePort, string? resolvedStunIp, string expectedProcessName = "IPGuard.ServiceHost.exe")
    {
        if (sourcePort < 1 || sourcePort > 65535 || string.IsNullOrWhiteSpace(resolvedStunIp) || string.IsNullOrWhiteSpace(logPayload))
            return false;

        var m = ClashUdpLogRegex().Match(logPayload);
        if (!m.Success) return false;

        if (!int.TryParse(m.Groups[1].Value, out int loggedPort) || loggedPort != sourcePort)
            return false;

        var procName = m.Groups[2].Value;
        bool procOk = string.Equals(procName, expectedProcessName, StringComparison.OrdinalIgnoreCase) ||
                      string.Equals(procName, "node.exe", StringComparison.OrdinalIgnoreCase);
        if (!procOk) return false;

        var dst = m.Groups[3].Value;
        bool dstOk = string.Equals(dst, "stun.l.google.com", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(dst, resolvedStunIp, StringComparison.OrdinalIgnoreCase);
        if (!dstOk) return false;

        return logPayload.Contains("using REJECT", StringComparison.Ordinal) &&
               logPayload.Contains("19302", StringComparison.Ordinal);
    }

    private static (string Ip, int Port)? ReadAddress(ReadOnlySpan<byte> value, ReadOnlySpan<byte> xorMask)
    {
        if (value.Length < 4) return null;
        byte family = value[1];
        int addrSize = family == 1 ? 4 : family == 2 ? 16 : 0;
        if (addrSize == 0 || value.Length != 4 + addrSize)
            return null;

        ushort rawPort = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(2, 2));
        int port = xorMask.IsEmpty ? rawPort : (rawPort ^ (int)(MagicCookie >> 16));
        if (port <= 0) return null;

        byte[] addr = value.Slice(4, addrSize).ToArray();
        if (!xorMask.IsEmpty)
        {
            // RFC 8489 §14.2: IPv4 XORs with 4-byte cookie; IPv6 XORs with cookie + 12-byte transaction ID.
            for (int i = 0; i < addrSize; i++)
                addr[i] ^= xorMask[i];
        }

        var ip = new IPAddress(addr);
        return (ip.ToString(), port);
    }

    private static StunParseResult Unknown(string error) =>
        new(false, "unknown", error, null, null);
}
