#if canImport(Testing)
import Testing
import Rfc6979

@Suite("Rfc6979 Swift Export Tests")
struct Rfc6979ExportTests {
    @Test("Rfc6979 module exports cleanly to Swift")
    func testRfc6979ExportSurface() throws {
        // Verify top-level Swift Export symbols compile and link cleanly without redeclaration or keyword issues.
        let typeName = String(describing: KGenerator.self)
        #expect(!typeName.isEmpty)
    }
}
#elseif canImport(XCTest)
import XCTest
import Rfc6979

final class Rfc6979ExportTests: XCTestCase {
    func testRfc6979ExportSurface() throws {
        let typeName = String(describing: KGenerator.self)
        XCTAssertFalse(typeName.isEmpty)
    }
}
#endif
