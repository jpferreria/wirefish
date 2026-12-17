import Foundation

/// Runs `tshark` to extract structured tab-separated packet fields and turns them
/// into beginner-friendly `PacketSummary` values.
public enum TsharkFieldExtractor {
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
        "_ws.expert.severity",
        "arp.opcode",
        "icmp.type"
    ]

    public static func baseArguments(inputPath: String) -> [String] {
        var args = [
            "-r", inputPath,
            "-l",
            "-T", "fields",
            "-E", "separator=\t",
            "-E", "occurrence=f"
        ]
        for field in fields {
            args.append("-e")
            args.append(field)
        }
        return args
    }

    /// Reads an offline `.pcap` or `.pcapng` file completely using `tshark`.
    public static func extractFile(tsharkURL: URL, fileURL: URL) async throws -> [PacketSummary] {
        try await Task.detached(priority: .userInitiated) {
            let process = Process()
            process.executableURL = tsharkURL
            process.arguments = baseArguments(inputPath: fileURL.path)

            let stdout = Pipe()
            let stderr = Pipe()
            process.standardOutput = stdout
            process.standardError = stderr

            try process.run()
            let data = stdout.fileHandleForReading.readDataToEndOfFile()
            _ = stderr.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()

            let output = String(data: data, encoding: .utf8) ?? ""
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

        let timeRel = Double(col(1)) ?? 0
        let source = col(2)
        let destination = col(3)
        let protocolName = col(4)
        let length = Int(col(5)) ?? 0
        let info = col(6)

        let tcpSport = optInt(7)
        let tcpDport = optInt(8)
        let udpSport = optInt(9)
        let udpDport = optInt(10)
        let sourcePort = tcpSport ?? udpSport
        let destinationPort = tcpDport ?? udpDport

        let tcpFlags = optString(11)
        let tcpStream = optString(12)
        let udpStream = optString(13)
        let streamId: String? = tcpStream.map { "tcp:\($0)" } ?? udpStream.map { "udp:\($0)" }

        let dnsQuery = optString(14)
        let dnsAnswer = optString(15)
        let dnsRcode = optInt(16)
        let tlsSNI = optString(17)
        let httpMethod = optString(18)
        let httpHost = optString(19)
        let httpURI = optString(20)
        let httpStatusCode = optInt(21)

        let isRetrans = !col(22).isEmpty || !col(23).isEmpty
        let expertSeverity = optString(24)
        let arpOpcode = optInt(25)
        let icmpType = optInt(26)

        let severity = classifySeverity(
            protocolName: protocolName,
            info: info,
            tcpFlags: tcpFlags,
            dnsRcode: dnsRcode,
            httpStatusCode: httpStatusCode,
            isRetransmission: isRetrans,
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
            expertSeverity: expertSeverity,
            severity: severity,
            category: category,
            humanSummary: humanSummary,
            streamId: streamId
        )
    }

    private static func classifySeverity(
        protocolName: String,
        info: String,
        tcpFlags: String?,
        dnsRcode: Int?,
        httpStatusCode: Int?,
        isRetransmission: Bool,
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
        if isRetransmission || lowerInfo.contains("retransmission") || lowerInfo.contains("dup ack") {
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
        arpOpcode: Int?,
        icmpType: Int?
    ) -> String {
        let proto = protocolName.uppercased()

        if isRetransmission {
            return "Resending lost packet (\(proto)) — waiting for reply"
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
            let target = (httpHost ?? destination) + (httpURI ?? "")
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
