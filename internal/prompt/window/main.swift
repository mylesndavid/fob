// Fob.app: the windows a person sees. It holds no secrets and makes no decisions.
//
//   Fob ask      read a question as a line of JSON, show it, write the answer
//   Fob notify   read a message as JSON, show it in the corner for a moment
//   Fob plugged  a drive was mounted: if it is a Fob, open it
//   Fob copy     put stdin on the clipboard, marked so clipboard apps skip it
//   Fob icon P   draw the app icon to P (used when building)
import AppKit
import SwiftUI

struct Question: Decodable {
  enum Kind: String, Decodable { case password, new, secret, approve, show }
  var kind: Kind
  var title: String
  var text: String
  var button: String?
  var suggest: String?
  var window: String?
  var value: String?
  var preview: Bool?
}

struct Answer: Encodable {
  var action: String
  var value: String?
}

struct Reply: Decodable {
  var error: String?
}

let accent = Color(red: 0.18, green: 0.55, blue: 0.50)

struct Mark: View {
  var size: CGFloat = 60
  var done = false
  var body: some View {
    RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
      .fill(LinearGradient(colors: [Color(red: 0.36, green: 0.74, blue: 0.66), accent], startPoint: .top, endPoint: .bottom))
      .overlay {
        Image(systemName: done ? "checkmark" : "key.horizontal.fill")
          .font(.system(size: size * 0.42, weight: .semibold))
          .foregroundStyle(.white)
          .contentTransition(.symbolEffect(.replace))
      }
      .frame(width: size, height: size)
      .accessibilityHidden(true)
  }
}

@MainActor @Observable final class Model {
  let question: Question
  var first = ""
  var second = ""
  var error: String?
  var checking = false
  var done = false
  var shakes = 0

  init(_ question: Question) { self.question = question }

  var ready: Bool {
    guard !checking, !done, !first.isEmpty else { return false }
    return question.kind != .new || !second.isEmpty
  }

  func submit() {
    guard ready else { return }
    if question.kind == .new, first != second {
      return fail("Those two don't match yet.")
    }
    error = nil
    checking = true
    send(Answer(action: "submit", value: first))
  }

  func choose(_ action: String) {
    send(Answer(action: action))
    NSApp.terminate(nil)
  }

  func receive(_ reply: Reply) {
    checking = false
    if let message = reply.error { return fail(message) }
    done = true
    first = ""
    second = ""
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) { NSApp.terminate(nil) }
  }

  private func fail(_ message: String) {
    error = message
    if question.kind == .password { first = "" }
    second = ""
    shakes += 1
  }

  private func send(_ answer: Answer) {
    guard let data = try? JSONEncoder().encode(answer) else { return }
    FileHandle.standardOutput.write(data + Data("\n".utf8))
  }
}

struct Shake: GeometryEffect {
  var animatableData: CGFloat
  func effectValue(size: CGSize) -> ProjectionTransform {
    ProjectionTransform(CGAffineTransform(translationX: 5 * sin(animatableData * .pi * 4), y: 0))
  }
}

struct Field: View {
  let label: String
  @Binding var text: String
  let bad: Bool
  let focused: Bool
  var body: some View {
    SecureField(label, text: $text)
      .textFieldStyle(.plain)
      .font(.system(size: 15))
      .padding(.horizontal, 13)
      .frame(height: 40)
      .background(.primary.opacity(0.06), in: .rect(cornerRadius: 11, style: .continuous))
      .overlay {
        RoundedRectangle(cornerRadius: 11, style: .continuous)
          .strokeBorder(bad ? Color.orange.opacity(0.8) : focused ? accent : .primary.opacity(0.12), lineWidth: focused || bad ? 1.5 : 1)
      }
  }
}

struct Press: ButtonStyle {
  var strong = false
  @Environment(\.isEnabled) private var enabled
  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .font(.system(size: 13.5, weight: strong ? .semibold : .medium))
      .foregroundStyle(strong ? AnyShapeStyle(.white) : AnyShapeStyle(.primary.opacity(0.8)))
      .frame(maxWidth: .infinity)
      .frame(height: 36)
      .background(strong ? AnyShapeStyle(accent) : AnyShapeStyle(.primary.opacity(0.07)), in: .rect(cornerRadius: 10, style: .continuous))
      .contentShape(.rect)
      .opacity(enabled ? 1 : 0.45)
      .scaleEffect(configuration.isPressed ? 0.98 : 1)
      .animation(.easeOut(duration: 0.1), value: configuration.isPressed)
  }
}

struct Panel: View {
  @Bindable var model: Model
  @FocusState private var focus: Int?
  @State private var shown = false
  @Environment(\.accessibilityReduceMotion) private var still

  private var q: Question { model.question }

  var body: some View {
    VStack(spacing: 0) {
      Mark(done: model.done)
      Text(model.done ? doneTitle : q.title)
        .font(.system(size: 20, weight: .semibold))
        .tracking(-0.2)
        .multilineTextAlignment(.center)
        .padding(.top, 16)
      if !q.text.isEmpty, q.kind != .approve {
        Text(q.text)
          .font(.system(size: 13))
          .lineSpacing(2)
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)
          .fixedSize(horizontal: false, vertical: true)
          .padding(.top, 6)
      }
      content.padding(.top, 20)
    }
    .padding(.horizontal, 30)
    .padding(.top, 32)
    .padding(.bottom, 22)
    .frame(width: q.kind == .approve || q.kind == .show ? 430 : 370)
    .background(.regularMaterial)
    .clipShape(.rect(cornerRadius: 22, style: .continuous))
    .overlay { RoundedRectangle(cornerRadius: 22, style: .continuous).strokeBorder(.primary.opacity(0.1)) }
    .tint(accent)
    .scaleEffect(shown || still ? 1 : 0.97)
    .opacity(shown ? 1 : 0)
    .animation(.spring(response: 0.3, dampingFraction: 1), value: shown)
    .animation(.easeOut(duration: 0.2), value: model.done)
    .onAppear {
      shown = true
      focus = 1
    }
    .onExitCommand { model.choose("cancel") }
  }

  private var doneTitle: String {
    switch q.kind {
    case .password: "You're in"
    default: "Saved"
    }
  }

  @ViewBuilder private var content: some View {
    switch q.kind {
    case .password, .new, .secret: entry
    case .approve: approve
    case .show: show
    }
  }

  private var entry: some View {
    VStack(spacing: 10) {
      if let suggest = q.suggest {
        VStack(spacing: 5) {
          Text("Here's a strong one, if you like it").font(.system(size: 11.5)).foregroundStyle(.secondary)
          Text(suggest).font(.system(size: 14, weight: .medium, design: .monospaced)).textSelection(.enabled)
            .multilineTextAlignment(.center)
        }
        .padding(12)
        .frame(maxWidth: .infinity)
        .background(accent.opacity(0.1), in: .rect(cornerRadius: 11, style: .continuous))
      }
      Group {
        Field(label: q.kind == .secret ? "Paste it here" : "Password", text: $model.first, bad: model.error != nil, focused: focus == 1)
          .focused($focus, equals: 1)
          .onSubmit { if q.kind == .new, model.second.isEmpty { focus = 2 } else { model.submit() } }
        if q.kind == .new {
          Field(label: "Same password again", text: $model.second, bad: model.error != nil, focused: focus == 2)
            .focused($focus, equals: 2)
            .onSubmit { model.submit() }
        }
      }
      .modifier(Shake(animatableData: still ? 0 : CGFloat(model.shakes)))
      .animation(.linear(duration: 0.3), value: model.shakes)
      .disabled(model.checking || model.done)

      Text(model.error ?? " ")
        .font(.system(size: 12))
        .foregroundStyle(.orange)
        .fixedSize(horizontal: false, vertical: true)
        .multilineTextAlignment(.center)
      HStack(spacing: 10) {
        Button("Not now") { model.choose("cancel") }.buttonStyle(Press())
        Button { model.submit() } label: {
          if model.checking { ProgressView().controlSize(.small) } else { Text(q.button ?? "Continue") }
        }
        .buttonStyle(Press(strong: true))
        .disabled(!model.ready && !model.checking)
      }
      Label(q.kind == .secret ? "Goes straight onto your Fob, encrypted" : "Stays on this Mac. Never sent anywhere.", systemImage: "lock.fill")
        .font(.system(size: 11))
        .foregroundStyle(.tertiary)
        .padding(.top, 8)
    }
    .onChange(of: model.error) { if model.error != nil { focus = 1 } }
  }

  private var approve: some View {
    VStack(spacing: 16) {
      ScrollView {
        Text(q.text)
          .font(.system(size: 12.5))
          .lineSpacing(2.5)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(14)
      }
      .frame(maxHeight: 260)
      .fixedSize(horizontal: false, vertical: true)
      .background(.primary.opacity(0.05), in: .rect(cornerRadius: 12, style: .continuous))
      // No default button: a stray Return must not allow anything.
      HStack(spacing: 10) {
        Button("Don't allow") { model.choose("deny") }.buttonStyle(Press())
        if let window = q.window { Button(window) { model.choose("window") }.buttonStyle(Press()) }
        Button("Allow once") { model.choose("once") }.buttonStyle(Press(strong: true))
      }
    }
  }

  private var show: some View {
    VStack(spacing: 16) {
      ScrollView {
        Text(q.value ?? "").font(.system(size: 13, design: .monospaced)).textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading).padding(14)
      }
      .frame(maxHeight: 240)
      .fixedSize(horizontal: false, vertical: true)
      .background(.primary.opacity(0.05), in: .rect(cornerRadius: 12, style: .continuous))
      Button("Done") { model.choose("done") }.buttonStyle(Press(strong: true))
    }
  }
}

/// A panel that can take typing without pulling you out of the app you are in.
final class FloatingPanel: NSPanel {
  override var canBecomeKey: Bool { true }
}

@MainActor func ask() async {
  var lines = FileHandle.standardInput.bytes.lines.makeAsyncIterator()
  guard let line = try? await lines.next(), var question = try? JSONDecoder().decode(Question.self, from: Data(line.utf8)) else { exit(2) }
  // Agents cannot fake this name in the question, because it is filled in here.
  let name = NSFullUserName().split(separator: " ").first.map(String.init) ?? ""
  question.title = question.title.replacing("{name}", with: name.isEmpty ? "" : ", \(name)")

  let model = Model(question)
  let host = NSHostingController(rootView: Panel(model: model))
  host.sizingOptions = [.preferredContentSize]
  let panel = FloatingPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
  panel.title = "Fob"
  panel.contentViewController = host // sizes the window to fit, and keeps it fitted
  panel.setContentSize(host.view.fittingSize)
  panel.isOpaque = false
  panel.backgroundColor = .clear
  panel.hasShadow = true
  panel.level = .floating
  panel.isMovableByWindowBackground = true
  panel.hidesOnDeactivate = false
  panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
  if let screen = NSScreen.main?.visibleFrame {
    panel.setFrameOrigin(NSPoint(x: screen.midX - panel.frame.width / 2, y: screen.midY - panel.frame.height / 2 + screen.height * 0.08))
  }
  if question.preview == true { panel.orderFrontRegardless() } else { panel.makeKeyAndOrderFront(nil) }

  while let line = try? await lines.next() {
    if let reply = try? JSONDecoder().decode(Reply.self, from: Data(line.utf8)) { model.receive(reply) }
  }
  // Fob hung up. If that was a success, the goodbye is still on screen.
  if !model.done { NSApp.terminate(nil) }
}

struct Notice: Decodable {
  var title: String
  var text: String
  var bad: Bool
}

struct Card: View {
  let notice: Notice
  let shown: Bool
  @Environment(\.accessibilityReduceMotion) private var still

  var body: some View {
    HStack(spacing: 11) {
      if notice.bad {
        Image(systemName: "hand.raised.fill")
          .font(.system(size: 15, weight: .semibold))
          .foregroundStyle(.white)
          .frame(width: 34, height: 34)
          .background(.orange, in: .rect(cornerRadius: 9, style: .continuous))
      } else {
        Mark(size: 34)
      }
      VStack(alignment: .leading, spacing: 2) {
        Text(notice.title).font(.system(size: 13, weight: .semibold)).lineLimit(1)
        Text(notice.text).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(3)
      }
      Spacer(minLength: 0)
    }
    .padding(12)
    .frame(width: 300)
    .background(.regularMaterial)
    .clipShape(.rect(cornerRadius: 16, style: .continuous))
    .overlay { RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(.primary.opacity(0.1)) }
    .opacity(shown ? 1 : 0)
    .offset(y: shown || still ? 0 : -8)
    .animation(.spring(response: 0.35, dampingFraction: 1), value: shown)
    .padding(16) // room for the shadow and the slide
  }
}

@MainActor func notify() async {
  let data = FileHandle.standardInput.readDataToEndOfFile()
  guard let notice = try? JSONDecoder().decode(Notice.self, from: data) else { exit(2) }
  let host = NSHostingController(rootView: Card(notice: notice, shown: false))
  host.sizingOptions = [.preferredContentSize]
  let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
  panel.contentViewController = host
  panel.setContentSize(host.view.fittingSize)
  panel.isOpaque = false
  panel.backgroundColor = .clear
  panel.hasShadow = true
  panel.level = .statusBar
  panel.ignoresMouseEvents = true // clicks go to whatever is underneath
  panel.hidesOnDeactivate = false
  panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
  if let screen = NSScreen.main?.visibleFrame {
    panel.setFrameOrigin(NSPoint(x: screen.maxX - panel.frame.width, y: screen.maxY - panel.frame.height))
  }
  panel.orderFrontRegardless()
  host.rootView = Card(notice: notice, shown: true)
  try? await Task.sleep(for: .seconds(notice.bad ? 7 : 3.5))
  host.rootView = Card(notice: notice, shown: false)
  try? await Task.sleep(for: .milliseconds(400))
  NSApp.terminate(nil)
}

func plugged() {
  let volumes = (try? FileManager.default.contentsOfDirectory(atPath: "/Volumes")) ?? []
  for name in volumes {
    let root = "/Volumes/" + name
    guard FileManager.default.fileExists(atPath: root + "/fob.json"), FileManager.default.fileExists(atPath: root + "/fob") else { continue }
    let task = Process()
    task.executableURL = URL(filePath: "/bin/sh")
    task.arguments = [root + "/fob", "unlock", "--plugged-in"]
    try? task.run()
    task.waitUntilExit()
  }
}

@MainActor func copy() {
  let text = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
  let board = NSPasteboard.general
  board.clearContents()
  // https://nspasteboard.org: clipboard apps skip anything marked concealed.
  board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
  if !board.setString(text, forType: .string) { exit(1) }
}

@MainActor func icon(_ path: String) {
  let renderer = ImageRenderer(content: Mark(size: 824).padding(100))
  guard let image = renderer.cgImage, let png = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else { exit(1) }
  do { try png.write(to: URL(filePath: path)) } catch { exit(1) }
}

let arguments = CommandLine.arguments
switch arguments.count > 1 ? arguments[1] : "" {
case "ask":
  let app = NSApplication.shared
  app.setActivationPolicy(.accessory)
  Task { await ask() }
  app.run()
case "notify":
  let app = NSApplication.shared
  app.setActivationPolicy(.accessory)
  Task { await notify() }
  app.run()
case "plugged": plugged()
case "copy": copy()
case "icon" where arguments.count == 3: icon(arguments[2])
default:
  print("This is part of Fob. Plug in your Fob, or type “fob” in a terminal.")
}
