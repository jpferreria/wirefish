import Foundation

/// Runs `tshark` to extract structured tab-separated packet fields and turns them
/// into beginner-friendly `PacketSummary` values.
public enum TsharkFieldExtractor {
    private enum Col {
        static let frameNumber = 0
        static let timeRelative = 1
        static let source = 2
        static let destination = 3
        static let protocolName = 4
        static let length = 5
        static let info = 6
        static let tcpSrcPort = 7
        static let tcpDstPort = 8
        static let udpSrcPort = 9
        static let udpDstPort = 10
        static let tcpFlags = 11
        static let tcpStream = 12
        static let udpStream = 13
        static let dnsQuery = 14
        static let dnsAnswer = 15
        static let dnsRcode = 16
        static let tlsSNI = 17
        static let httpMethod = 18
        static let httpHost = 19
        static let httpURI = 20
        static let httpStatusCode = 21
        static let tcpRetransmission = 22
        static let tcpFastRetransmission = 23
        static let tcpDuplicateAck = 24
        static let expertSeverity = 25
        static let arpOpcode = 26
        static let icmpType = 27
        static let ethSrcResolved = 28
        static let ethDstResolved = 29
        static let ethSrc = 30
        static let arpSrcIP = 31
        static let arpSrcMAC = 32
        static let httpAuthorization = 33
        static let frameComment = 34
        static let httpContentType = 35
        static let httpUserAgent = 36
        static let httpFileData = 37
    }

    public static let fields: [String] = [
        "frame.number",
        "frame.time_relative",
        "_ws.col.Source",
        "_ws.col.Destination",
        "_ws.col.Protocol",
        "frame.len",
        "_ws.col.Info",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "tcp.flags.str",
        "tcp.stream",
        "udp.stream",
        "dns.qry.name",
        "dns.a",
        "dns.flags.rcode",
        "tls.handshake.extensions_server_name",
        "http.request.method",
        "http.host",
        "http.request.uri",
        "http.response.code",
        "tcp.analysis.retransmission",
        "tcp.analysis.fast_retransmission",
        "tcp.analysis.duplicate_ack",
        "_ws.expert.severity",
        "arp.opcode",
        "icmp.type",
        "eth.src_resolved",
        "eth.dst_resolved",
        "eth.src",
        "arp.src.proto_ipv4",
        "arp.src.hw_mac",
        "http.authorization",
        "frame.comment",
        "http.content_type",
        "http.user_agent",
        "http.file_data"
    ]

    public static func baseArguments(inputPath: String, tlsKeylogPath: String? = nil) -> [String] {
        var args: [String] = []
        if let keylog = tlsKeylogPath?.trimmingCharacters(in: .whitespacesAndNewlines),
           !keylog.isEmpty,
           FileManager.default.fileExists(atPath: keylog) {
            args.append("-o")
            args.append("tls.keylog_file:\(keylog)")
        }
        args.append(contentsOf: [
            "-r", inputPath,
            "-l",
            "-T", "fields",
            "-E", "separator=\t",
            "-E", "occurrence=f"
        ])
        for field in fields {
            args.append("-e")
            args.append(field)
        }
        return args
    }

    /// Reads an offline `.pcap` or `.pcapng` file completely using `tshark`.
    public static func extractFile(tsharkURL: URL, fileURL: URL, tlsKeylogPath: String? = nil) async throws -> [PacketSummary] {
        try await Task.detached(priority: .userInitiated) {
            let result = try WiresharkToolchain.runProcess(
                executable: tsharkURL,
                arguments: baseArguments(inputPath: fileURL.path, tlsKeylogPath: tlsKeylogPath)
            )
            if result.exitCode != 0 && result.stdout.isEmpty {
                let errMsg = String(data: result.stderr, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                throw ExportError.tsharkFailed(errMsg.isEmpty ? "tshark exited with status \(result.exitCode)" : errMsg)
            }

            let output = String(data: result.stdout, encoding: .utf8) ?? ""
            var packets: [PacketSummary] = []
            for line in output.split(whereSeparator: \.isNewline) {
                if let summary = parseFieldLine(String(line)) {
                    packets.append(summary)
                }
            }
            return packets
        }.value
    }

    /// Parses one tab-separated output line emitted by `tshark -T fields`.
    public static func parseFieldLine(_ line: String) -> PacketSummary? {
        let cols = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard cols.count >= 7,
              let number = Int(cols[0].trimmingCharacters(in: .whitespaces)) else {
            return nil
        }

        func col(_ index: Int) -> String {
            index < cols.count ? cols[index].trimmingCharacters(in: .whitespacesAndNewlines) : ""
        }

        func optString(_ index: Int) -> String? {
            let val = col(index)
            return val.isEmpty ? nil : val
        }

        func optInt(_ index: Int) -> Int? {
            Int(col(index))
        }

        let timeRel = Double(col(Col.timeRelative)) ?? 0
        let source = col(Col.source)
        let destination = col(Col.destination)
        let protocolName = col(Col.protocolName)
        let length = Int(col(Col.length)) ?? 0
        let info = col(Col.info)

        let tcpSport = optInt(Col.tcpSrcPort)
        let tcpDport = optInt(Col.tcpDstPort)
        let udpSport = optInt(Col.udpSrcPort)
        let udpDport = optInt(Col.udpDstPort)
        let sourcePort = tcpSport ?? udpSport
        let destinationPort = tcpDport ?? udpDport

        let tcpFlags = optString(Col.tcpFlags)
        let tcpStream = optString(Col.tcpStream)
        let udpStream = optString(Col.udpStream)
        let streamId: String? = tcpStream.map { "tcp:\($0)" } ?? udpStream.map { "udp:\($0)" }

        let dnsQuery = optString(Col.dnsQuery)
        let dnsAnswer = optString(Col.dnsAnswer)
        let dnsRcode = optInt(Col.dnsRcode)
        let tlsSNI = optString(Col.tlsSNI)
        let httpMethod = optString(Col.httpMethod)
        let httpHost = optString(Col.httpHost)
        let httpURI = optString(Col.httpURI)
        let httpStatusCode = optInt(Col.httpStatusCode)

        let isRetrans = !col(Col.tcpRetransmission).isEmpty || !col(Col.tcpFastRetransmission).isEmpty
        let isDupAck = !col(Col.tcpDuplicateAck).isEmpty
        let expertSeverity = optString(Col.expertSeverity)
        let arpOpcode = optInt(Col.arpOpcode)
        let icmpType = optInt(Col.icmpType)
        let ethSrcResolved = optString(Col.ethSrcResolved)
        let ethDstResolved = optString(Col.ethDstResolved)
        let ethSrc = optString(Col.ethSrc)
        let arpSrcIP = optString(Col.arpSrcIP)
        let arpSrcMAC = optString(Col.arpSrcMAC)
        // Only record presence of an Authorization header; never store raw credentials.
        let hasHTTPAuthorization = !col(Col.httpAuthorization).isEmpty
        let frameComment = optString(Col.frameComment)
        let httpContentType = optString(Col.httpContentType)
        let httpUserAgent = optString(Col.httpUserAgent)
        let rawBodyHex = col(Col.httpFileData)
        let aiMeta: (model: String?, mcpMethod: String?, toolNames: [String])
        if !rawBodyHex.isEmpty, let bodyData = AIPayloadParser.decodeTsharkHexBytes(rawBodyHex) {
            aiMeta = AIPayloadParser.extractMetadata(from: bodyData, uri: httpURI)
        } else if let uri = httpURI, uri.contains("/models/") {
            aiMeta = AIPayloadParser.extractMetadata(from: Data(), uri: uri)
        } else {
            aiMeta = (nil, nil, [])
        }

        let severity = classifySeverity(
            protocolName: protocolName,
            info: info,
            tcpFlags: tcpFlags,
            dnsRcode: dnsRcode,
            httpStatusCode: httpStatusCode,
            isRetransmission: isRetrans,
            isDuplicateAck: isDupAck,
            expertSeverity: expertSeverity
        )

        let category = classifyCategory(
            protocolName: protocolName,
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            severity: severity
        )

        let humanSummary = buildHumanSummary(
            protocolName: protocolName,
            source: source,
            destination: destination,
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            info: info,
            tcpFlags: tcpFlags,
            dnsQuery: dnsQuery,
            dnsAnswer: dnsAnswer,
            dnsRcode: dnsRcode,
            tlsSNI: tlsSNI,
            httpMethod: httpMethod,
            httpHost: httpHost,
            httpURI: httpURI,
            httpStatusCode: httpStatusCode,
            isRetransmission: isRetrans,
            isDuplicateAck: isDupAck,
            arpOpcode: arpOpcode,
            icmpType: icmpType
        )

        return PacketSummary(
            number: number,
            timeRelative: timeRel,
            source: source,
            destination: destination,
            protocolName: protocolName,
            length: length,
            info: info,
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            tcpFlags: tcpFlags,
            dnsQuery: dnsQuery,
            dnsAnswer: dnsAnswer,
            dnsRcode: dnsRcode,
            tlsSNI: tlsSNI,
            httpMethod: httpMethod,
            httpHost: httpHost,
            httpURI: httpURI,
            httpStatusCode: httpStatusCode,
            isRetransmission: isRetrans,
            isDuplicateAck: isDupAck,
            expertSeverity: expertSeverity,
            ethSource: ethSrc,
            ethSourceResolved: ethSrcResolved,
            ethDestinationResolved: ethDstResolved,
            arpSrcIP: arpSrcIP,
            arpSrcMAC: arpSrcMAC,
            hasHTTPAuthorization: hasHTTPAuthorization,
            severity: severity,
            category: category,
            humanSummary: humanSummary,
            streamId: streamId,
            comment: frameComment,
            httpContentType: httpContentType,
            httpUserAgent: httpUserAgent,
            aiModelName: aiMeta.model,
            aiToolNames: aiMeta.toolNames,
            mcpMethod: aiMeta.mcpMethod
        )
    }

    private static func classifySeverity(
        protocolName: String,
        info: String,
        tcpFlags: String?,
        dnsRcode: Int?,
        httpStatusCode: Int?,
        isRetransmission: Bool,
        isDuplicateAck: Bool,
        expertSeverity: String?
    ) -> PacketSeverity {
        let lowerInfo = info.lowercased()
        let flags = tcpFlags?.uppercased() ?? ""
        let proto = protocolName.uppercased()

        if flags.contains("R") || lowerInfo.contains("rst") {
            return .error
        }
        if let rcode = dnsRcode, rcode != 0 {
            return .error
        }
        if let code = httpStatusCode, code >= 400 {
            return code >= 500 ? .error : .warning
        }
        if let exp = expertSeverity?.lowercased() {
            if exp == "error" { return .error }
            if exp == "warn" || exp == "warning" { return .warning }
        }
        if isRetransmission || isDuplicateAck || lowerInfo.contains("retransmission") || lowerInfo.contains("dup ack") {
            return .warning
        }
        if proto == "HTTP" {
            return .caution
        }
        return .normal
    }

    private static func classifyCategory(
        protocolName: String,
        sourcePort: Int?,
        destinationPort: Int?,
        severity: PacketSeverity
    ) -> TrafficCategory {
        if severity == .error || severity == .warning {
            return .error
        }
        let proto = protocolName.uppercased()
        if proto == "DNS" || proto == "MDNS" {
            return .dns
        }
        if proto == "ARP" || proto == "ICMP" || proto == "ICMPV6" || proto == "DHCP" || proto == "SSDP" {
            return .local
        }
        if proto.contains("TLS") {
            return .security
        }
        if proto.contains("HTTP") || proto == "QUIC" ||
            destinationPort == 80 || destinationPort == 443 ||
            sourcePort == 80 || sourcePort == 443 {
            return .web
        }
        return .other
    }

    private static func buildHumanSummary(
        protocolName: String,
        source: String,
        destination: String,
        sourcePort: Int?,
        destinationPort: Int?,
        info: String,
        tcpFlags: String?,
        dnsQuery: String?,
        dnsAnswer: String?,
        dnsRcode: Int?,
        tlsSNI: String?,
        httpMethod: String?,
        httpHost: String?,
        httpURI: String?,
        httpStatusCode: Int?,
        isRetransmission: Bool,
        isDuplicateAck: Bool,
        arpOpcode: Int?,
        icmpType: Int?
    ) -> String {
        let proto = protocolName.uppercased()

        if isRetransmission {
            return "Resending lost packet (\(proto)) — waiting for reply"
        }

        if isDuplicateAck {
            return "Duplicate ACK — receiver noticed a gap in packets"
        }

        if proto == "DNS" || proto == "MDNS" {
            if let rcode = dnsRcode, rcode == 3, let q = dnsQuery {
                return "Domain not found: \(q) (NXDOMAIN)"
            }
            if let rcode = dnsRcode, rcode != 0, let q = dnsQuery {
                return "DNS lookup failed for \(q) (code \(rcode))"
            }
            if let ans = dnsAnswer, let q = dnsQuery {
                return "DNS answer: \(q) is at \(ans)"
            }
            if let q = dnsQuery {
                return "\(proto) lookup: Where is \(q)?"
            }
        }

        if let sni = tlsSNI {
            return "Starting encrypted HTTPS connection to \(sni)"
        }

        if let method = httpMethod {
            let safeURI = httpURI.map { AIPayloadParser.redactQuerySecrets(in: $0) } ?? ""
            let target = (httpHost ?? destination) + safeURI
            return "Unencrypted web request: \(method) \(target)"
        }

        if let code = httpStatusCode {
            let meaning = code < 300 ? "Success" : (code < 400 ? "Redirect" : "Error")
            return "Unencrypted web response: \(code) (\(meaning))"
        }

        if proto == "ARP" {
            if arpOpcode == 1 {
                return "Asking local network: Who has this IP?"
            } else if arpOpcode == 2 {
                return "Local device replied with its hardware address"
            }
            return "Local device address discovery (ARP)"
        }

        if proto == "ICMP" || proto == "ICMPV6" {
            if icmpType == 8 || info.lowercased().contains("request") {
                return "Ping request checking if \(destination) is reachable"
            } else if icmpType == 0 || info.lowercased().contains("reply") {
                return "Ping reply from \(source) (reachable)"
            }
        }

        if proto.contains("TLS") {
            if info.lowercased().contains("server hello") {
                return "Server agreed on encryption settings (TLS)"
            }
            if info.lowercased().contains("application data") {
                return "Encrypted HTTPS data transfer"
            }
            return "Encrypted TLS traffic"
        }

        if proto == "TCP" {
            let flags = tcpFlags?.uppercased() ?? ""
            if flags.contains("R") {
                return "Connection abruptly closed (TCP Reset)"
            }
            if flags.contains("S") && flags.contains("A") {
                return "Server accepted connection (SYN-ACK)"
            }
            if flags.contains("S") {
                let portHint = destinationPort.map { "port \($0)" } ?? "server"
                return "Opening connection to \(portHint) (SYN)"
            }
            if flags.contains("F") {
                return "Polite connection close (FIN)"
            }
            if flags.contains("P") {
                return "Sending data over TCP connection"
            }
            if flags.contains("A") {
                return "Confirming data received (ACK)"
            }
        }

        let trimmed = info.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "\(protocolName) packet (\(source) → \(destination))" : trimmed
    }
}
