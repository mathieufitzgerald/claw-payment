import Foundation
import KeychainAccess

@MainActor
final class API: ObservableObject {
    static let shared = API()
    private let base = URL(string: "https://your.domain")!
    private let keychain = Keychain(service: "com.your.arcade")

    @Published var balance = 0
    private(set) var access: String? {
        didSet { try? keychain.set(access ?? "", key: "access") }
    }

    private init() { access = try? keychain.get("access") }

    // MARK: Auth
    func signup(email: String, pw: String) async throws {
        try await auth("signup", email, pw)
    }
    func login(email: String, pw: String) async throws {
        try await auth("login", email, pw)
    }
    private func auth(_ path:String,_ e:String,_ p:String) async throws {
        struct R:Decodable{let access:String}
        let r:R = try await post("/\(path)", ["email":e,"password":p])
        access = r.access
        try await fetchBalance()
    }
    func refreshIfNeeded() async {
        guard let a=access else { return }
        let payload = a.split(separator: ".")[1]                        // JWT mid-part
        if let exp = try? JSONDecoder().decode([String:Int].self,
                 from: Data(base64Encoded: String(payload)+"==")!).plus("exp"),
           Date(timeIntervalSince1970: TimeInterval(exp-60)) < Date() {
            struct R:Decodable{let access:String}
            if let r:R = try? await post("/refresh", [:]) { access=r.access }
        }
    }

    // MARK: Business
    func fetchBalance() async throws { balance = (try await get("/balance") as Credits).credits }
    func topUp(_ amount:Int) async throws { try await post("/balance/top-up", ["amount":amount]); try await fetchBalance() }
    func send(machine:String, credits:Int) async throws { try await post("/credit", ["machine_id":machine,"credits":credits]); try await fetchBalance() }

    // MARK: HTTP helpers
    private func get<T:Decodable>(_ p:String) async throws -> T {
        var r = URLRequest(url: base.appendingPathComponent(p)); addAuth(&r)
        let (d,_) = try await URLSession.shared.data(for: r)
        return try JSONDecoder().decode(T.self, from: d)
    }
    private func post<T:Decodable>(_ p:String,_ body:[String:Any]) async throws -> T {
        var r = URLRequest(url: base.appendingPathComponent(p)); r.httpMethod="POST"
        r.addValue("application/json", forHTTPHeaderField: "Content-Type"); addAuth(&r)
        r.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (d,_) = try await URLSession.shared.data(for: r)
        return try JSONDecoder().decode(T.self, from: d)
    }
    private func addAuth(_ r:inout URLRequest){ if let t=access{ r.addValue("Bearer \(t)", forHTTPHeaderField:"Authorization") } }

    struct Credits:Decodable{let credits:Int}
}
