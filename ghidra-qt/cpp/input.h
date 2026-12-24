#pragma once
// Key forwarding (keys go to Rust's context-sensitive dispatch first) and the
// event pump (drains the Rust UiEventQueue when its wake fd is readable).
#include <QObject>
#include <QPointer>
#include <QString>
#include <cstdint>
#include <functional>
#include <set>

class QSocketNotifier;

namespace ghidra_qt {

class MainWindow;

/// Application-level event filter: every key press goes to Rust
/// `dispatch_key` with the provider owning the receiving widget. Handled keys
/// (performed / disabled / ambiguous) are consumed; others pass through.
class KeyForwarder : public QObject {
public:
    explicit KeyForwarder(MainWindow* window);
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    MainWindow* m_window;
    // The app-level filter sees a key event again for every parent it
    // propagates to; dispatch each event once. A repeat is the same event at
    // an ancestor of the last receiver: a new event can reuse a freed one's
    // address (and synthetic events share timestamp 0).
    const QEvent* m_lastEvent = nullptr;
    unsigned long m_lastTimestamp = 0;
    QPointer<QObject> m_lastWatched;
};

/// Watches the Rust wake fd; on readiness drains events and applies them.
class EventPump : public QObject {
public:
    /// `echoStatus` also prints "status: <text>" lines to stdout (smoke tests).
    EventPump(MainWindow* window, bool echoStatus);
    /// Smoke tests: answer every prompt with `answer` instead of showing a
    /// dialog, echoing "prompt: <title>".
    void setPromptAnswer(const QString& answer);
    /// Drains and applies pending events now.
    void pump();
    /// No task is running (every TaskProgress seen has had its TaskDone).
    bool tasksIdle() const { return m_activeTasks.empty(); }
    /// How many tasks have finished since the start.
    int tasksFinished() const { return m_finishedTasks; }

private:
    void showPrompt(uint64_t id, const QString& title, const QString& label, const QString& initial);
    void showDialog(uint64_t id);
    void applyTheme(bool dark);

public:

private:
    MainWindow* m_window;
    QSocketNotifier* m_notifier = nullptr;
    bool m_echo;
    bool m_autoAnswer = false;
    QString m_promptAnswer;
    std::set<uint64_t> m_activeTasks;
    int m_finishedTasks = 0;
};

}  // namespace ghidra_qt
