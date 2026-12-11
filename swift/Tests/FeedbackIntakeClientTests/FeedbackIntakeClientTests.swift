import XCTest
@testable import FeedbackIntakeClient

final class FeedbackIntakeClientBootstrapTests: XCTestCase {
    func testAPIVersion() {
        XCTAssertEqual(FeedbackIntakeModule.apiVersion, "v1")
    }
}
