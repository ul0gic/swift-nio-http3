//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import HTTPTypes

/// Field values are octets, including obs-text (RFC 9110 § 5.5).
public struct QPACKFieldValue: Sendable, Hashable, ExpressibleByStringLiteral {
    private enum Storage: Sendable {
        case text(String)
        case bytes([UInt8])
    }

    private let storage: Storage

    public init(_ string: String) {
        self.storage = .text(string)
    }

    public init(stringLiteral value: String) {
        self.init(value)
    }

    @available(anyAppleOS 27, *)
    public init(_ bytes: some Collection<UInt8>) {
        if let text = String(validating: bytes, as: UTF8.self) {
            self.storage = .text(text)
        } else {
            self.storage = .bytes(Array(bytes))
        }
    }

    @available(anyAppleOS 27, *)
    init(_ field: HTTPField) {
        self = field.withUnsafeBytesOfValue { Self($0) }
    }

    public func withUnsafeBytes<Result>(_ body: (UnsafeBufferPointer<UInt8>) -> Result) -> Result {
        switch self.storage {
        case .text(var string): return string.withUTF8(body)
        case .bytes(let bytes): return bytes.withUnsafeBufferPointer(body)
        }
    }

    var count: Int {
        switch self.storage {
        case .text(let string): return string.utf8.count
        case .bytes(let bytes): return bytes.count
        }
    }

    /// The exact UTF-8 value, or nil if the bytes are not UTF-8.
    public var text: String? {
        guard case .text(let string) = self.storage else { return nil }
        return string
    }

    var lossyString: String {
        self.text ?? self.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }

    func field(named name: HTTPField.Name) -> HTTPField {
        switch self.storage {
        case .text(let text): return HTTPField(name: name, value: text)
        case .bytes(let bytes): return HTTPField(name: name, value: bytes)
        }
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.withUnsafeBytes { left in rhs.withUnsafeBytes { left.elementsEqual($0) } }
    }

    public func hash(into hasher: inout Hasher) {
        self.withUnsafeBytes { hasher.combine(bytes: UnsafeRawBufferPointer($0)) }
    }
}
