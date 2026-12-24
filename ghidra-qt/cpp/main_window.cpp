#include "ghidra-qt/cpp/main_window.h"
#include "ghidra-qt/cpp/views/listing_view.h"

#include <algorithm>
#include <functional>
#include <utility>
#include <vector>

#include <QAbstractItemView>
#include <QApplication>
#include <QCloseEvent>
#include <QContextMenuEvent>
#include <QLineEdit>
#include <QMouseEvent>
#include <QTableView>
#include <QTreeView>
#include <QMenu>
#include <QMenuBar>
#include <QProgressBar>
#include <QTextEdit>
#include <QToolBar>
#include <QItemSelectionModel>
#include <QStatusBar>

#include "DockAreaWidget.h"
#include "DockManager.h"
#include "DockWidget.h"
#include "ghidra-qt/cpp/action_bridge.h"
#include "ghidra-qt/cpp/bridge_call.h"
#include "ghidra-qt/cpp/views/views.h"
#include "ghidra-qt/src/bridge.rs.h"

namespace ghidra_qt {
namespace {
QString qs(const rust::String& s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }

struct Placement {
    ads::DockWidgetArea area;
    const char* name;
};

// WindowPosition code (0 top, 1 bottom, 2 left, 3 right, 4 window, 5 stack) -> ADS area.
Placement placementFor(uint8_t position) {
    switch (position) {
        case 0: return {ads::TopDockWidgetArea, "Top"};
        case 1: return {ads::BottomDockWidgetArea, "Bottom"};
        case 2: return {ads::LeftDockWidgetArea, "Left"};
        case 3: return {ads::RightDockWidgetArea, "Right"};
        case 4: return {ads::NoDockWidgetArea, "Window"};
        default: return {ads::CenterDockWidgetArea, "Stack"};
    }
}

const char* viewName(uint8_t kind) {
    switch (kind) {
        case 0: return "table";
        case 1: return "tree";
        case 2: return "text";
        case 3: return "form";
        case 4: return "listing";
        default: return "custom";
    }
}
}  // namespace

MainWindow::MainWindow(const QString& title, QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(title);
    resize(1200, 800);
    statusBar();
    // Config flags must be set before the dock manager is created.
    ads::CDockManager::setConfigFlag(ads::CDockManager::OpaqueSplitterResize, true);
    m_dockManager = new ads::CDockManager(this);
    m_toolBar = addToolBar(QStringLiteral("Main"));
    m_toolBar->setObjectName(QStringLiteral("MainToolBar"));
    m_progress = new QProgressBar(this);
    m_progress->setMaximumWidth(200);
    m_progress->hide();
    statusBar()->addPermanentWidget(m_progress);
    buildDocks();
    installPopups();
    rebuildActions();
    connect(qApp, &QApplication::focusChanged, this, [this] { rebuildActions(); });
}

MainWindow::~MainWindow() { QObject::disconnect(qApp, nullptr, this, nullptr); }

int64_t MainWindow::providerOfObject(QObject* object) const {
    for (QObject* o = object; o; o = o->parent()) {
        if (auto* dock = qobject_cast<ads::CDockWidget*>(o)) return providerOf(dock);
    }
    return -1;
}

int64_t MainWindow::focusedProvider() const { return providerOfObject(QApplication::focusWidget()); }

void MainWindow::rebuildActions() {
    const FocusedProvider focused = [this] { return focusedProvider(); };
    rebuildMenuBar(menuBar(), statusBar(), focused);
    rebuildToolBar(m_toolBar, statusBar(), focused);
}

void MainWindow::showTaskProgress(const QString& message, uint64_t progress, uint64_t maximum) {
    if (message.isEmpty() && maximum == 0) {
        m_progress->hide();
        return;
    }
    m_progress->setRange(0, static_cast<int>(maximum));
    m_progress->setValue(static_cast<int>(progress));
    m_progress->setFormat(message + QStringLiteral(" %p%"));
    m_progress->show();
}

QStringList MainWindow::menuSummary() { return dumpMenuBar(menuBar()); }

void MainWindow::viewChanged(int64_t pid) {
    for (auto it = m_providers.cbegin(); it != m_providers.cend(); ++it) {
        if (it.value() != pid || !it.key()->widget()) continue;
        if (auto* listing = dynamic_cast<ListingView*>(it.key()->widget())) {
            listing->refresh();
            continue;
        }
        if (auto* text = dynamic_cast<RustTextView*>(it.key()->widget())) {
            text->reload();
            continue;
        }
        // A table's rows may have changed count or order (an edit under a
        // filter or sort): the model re-reads them.
        for (auto* table : it.key()->widget()->findChildren<QTableView*>()) {
            if (auto* model = dynamic_cast<RustTableModel*>(table->model())) model->reload();
        }
        it.key()->widget()->update();
    }
}

namespace {
rust::Str rs(const QByteArray& utf8) { return rust::Str(utf8.constData(), static_cast<size_t>(utf8.size())); }
QTableView* tableOf(ads::CDockWidget* dock) {
    return dock && dock->widget() ? dock->widget()->findChild<QTableView*>() : nullptr;
}
QTreeView* treeOf(ads::CDockWidget* dock) { return dock ? qobject_cast<QTreeView*>(dock->widget()) : nullptr; }
}  // namespace

void MainWindow::selectRow(int64_t pid, uint64_t row, bool hasRow) {
    if (!hasRow) return;  // a window with no row for the location keeps its selection, as Java does
    for (auto it = m_providers.cbegin(); it != m_providers.cend(); ++it) {
        if (it.value() != pid) continue;
        QTableView* table = tableOf(it.key());
        if (!table || !table->model() || static_cast<int>(row) >= table->model()->rowCount()) continue;
        const QModelIndex index = table->model()->index(static_cast<int>(row), 0);
        table->selectionModel()->setCurrentIndex(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        table->scrollTo(index, QAbstractItemView::PositionAtCenter);
    }
}

void MainWindow::selectNode(int64_t pid, uint64_t node, bool hasNode) {
    if (!hasNode) return;
    for (auto it = m_providers.cbegin(); it != m_providers.cend(); ++it) {
        if (it.value() != pid) continue;
        QTreeView* tree = treeOf(it.key());
        auto* model = tree ? dynamic_cast<RustTreeModel*>(tree->model()) : nullptr;
        if (!model) continue;
        const QModelIndex index = model->indexForNode(node);
        if (!index.isValid()) continue;
        for (QModelIndex p = model->parent(index); p.isValid(); p = model->parent(p)) tree->expand(p);
        tree->selectionModel()->setCurrentIndex(index, QItemSelectionModel::ClearAndSelect);
        tree->scrollTo(index, QAbstractItemView::PositionAtCenter);
    }
}

bool MainWindow::invokeLocal(const QString& spec) {
    const QString title = spec.section(QLatin1Char(':'), 0, 0);
    const QString tooltip = spec.section(QLatin1Char(':'), 1);
    ads::CDockWidget* dock = dockByTitle(title);
    if (!dock) return false;
    const int64_t pid = providerOf(dock);
    showProvider(pid, true);
    uint64_t action = 0;
    if (!bridgeCall(statusBar(), [&] { action = local_action(static_cast<uint64_t>(pid), rs(tooltip.toUtf8())); })) return false;
    return bridgeCall(statusBar(), [&] { invoke_action(action, pid); });
}

QStringList MainWindow::dumpTable(const QString& title) const {
    QStringList out;
    QTableView* table = tableOf(dockByTitle(title));
    if (!table || !table->model()) return out;
    QAbstractItemModel* model = table->model();
    for (int r = 0; r < model->rowCount(); ++r) {
        QStringList cells;
        for (int c = 0; c < model->columnCount(); ++c) cells << model->index(r, c).data().toString();
        const bool selected = table->selectionModel()->isRowSelected(r, QModelIndex());
        out << QStringLiteral("%1\t%2").arg(selected ? QStringLiteral("*") : QStringLiteral(" "), cells.join(QLatin1Char('\t')));
    }
    return out;
}

QStringList MainWindow::dumpTree(const QString& title) const {
    QStringList out;
    QTreeView* tree = treeOf(dockByTitle(title));
    if (!tree || !tree->model()) return out;
    std::function<void(const QModelIndex&, int)> walk = [&](const QModelIndex& parent, int depth) {
        for (int r = 0; r < tree->model()->rowCount(parent); ++r) {
            const QModelIndex index = tree->model()->index(r, 0, parent);
            const bool selected = tree->selectionModel()->isSelected(index);
            out << QStringLiteral("%1%2%3").arg(selected ? QStringLiteral("*") : QStringLiteral(" "),
                                                QString(depth * 2, QLatin1Char(' ')), index.data().toString());
            if (tree->isExpanded(index)) walk(index, depth + 1);
        }
    };
    walk(QModelIndex(), 0);
    return out;
}

void MainWindow::reloadTextViews() {
    for (auto it = m_providers.cbegin(); it != m_providers.cend(); ++it) {
        if (auto* text = it.key()->widget() ? dynamic_cast<RustTextView*>(it.key()->widget()) : nullptr) text->reload();
    }
}

QStringList MainWindow::dumpText(const QString& title, bool runs) const {
    ads::CDockWidget* dock = dockByTitle(title);
    auto* view = dock ? dynamic_cast<RustTextView*>(dock->widget()) : nullptr;
    if (!view) return {};
    QStringList out = view->toPlainText().split(QLatin1Char('\n'));
    if (runs) out << view->dumpRuns();
    return out;
}

bool MainWindow::clickText(const QString& title, const QString& text, bool doubleClick) {
    ads::CDockWidget* dock = dockByTitle(title);
    auto* view = dock ? dynamic_cast<RustTextView*>(dock->widget()) : nullptr;
    QPoint at;
    if (!view || !view->locate(text, &at)) return false;
    QWidget* viewport = view->viewport();
    auto send = [&](QEvent::Type type) {
        QMouseEvent e(type, QPointF(at), QPointF(viewport->mapToGlobal(at)), Qt::LeftButton,
                      type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton, Qt::NoModifier);
        QApplication::sendEvent(viewport, &e);
    };
    send(QEvent::MouseButtonPress);
    send(QEvent::MouseButtonRelease);
    if (doubleClick) {
        send(QEvent::MouseButtonDblClick);
        send(QEvent::MouseButtonRelease);
    }
    return true;
}

void MainWindow::applyDockTheme(bool dark) {
    static const QString adsLight = m_dockManager->styleSheet();
    m_dockManager->setStyleSheet(dark ? QString() : adsLight);
}

void MainWindow::showProvider(int64_t pid, bool focus) {
    for (auto it = m_providers.cbegin(); it != m_providers.cend(); ++it) {
        if (it.value() != pid) continue;
        ads::CDockWidget* dock = it.key();
        if (dock->isClosed() && !dock->dockAreaWidget()) placeDock(dock, m_positions.value(dock));
        dock->toggleView(true);
        dock->setAsCurrentTab();
        dock->raise();
        // Java ShowComponentAction: showComponent(..., requestFocus = true)
        if (focus) focusDock(dock->windowTitle());
    }
}

bool MainWindow::focusDock(const QString& title) {
    ads::CDockWidget* dock = dockByTitle(title);
    if (!dock || !dock->widget()) return false;
    dock->toggleView(true);
    dock->setAsCurrentTab();
    // The provider's main view: the dock's widget itself when it is one (a
    // QTreeView's own children include its QHeaderView, which takes no focus),
    // else the first focusable view/editor inside it.
    QWidget* root = dock->widget();
    auto focusable = [](QWidget* w) { return w && w->focusPolicy() != Qt::NoFocus; };
    QWidget* target = nullptr;
    if ((qobject_cast<QAbstractItemView*>(root) || qobject_cast<QTextEdit*>(root)) && focusable(root)) target = root;
    for (QAbstractItemView* v : root->findChildren<QAbstractItemView*>()) {
        if (!target && focusable(v)) target = v;
    }
    for (QTextEdit* t : root->findChildren<QTextEdit*>()) {
        if (!target && focusable(t)) target = t;
    }
    for (QLineEdit* e : root->findChildren<QLineEdit*>()) {
        if (!target && focusable(e)) target = e;
    }
    if (!target) target = root;
    target->setFocus(Qt::OtherFocusReason);
    return true;
}

// Popups: a context-menu request inside a dock shows that provider's popup.
void MainWindow::installPopups() {
    for (auto it = m_providers.constBegin(); it != m_providers.constEnd(); ++it) {
        QWidget* content = it.key()->widget();
        if (!content) continue;
        const uint64_t pid = static_cast<uint64_t>(it.value());
        for (QWidget* w : content->findChildren<QWidget*>()) {
            w->setContextMenuPolicy(Qt::CustomContextMenu);
            connect(w, &QWidget::customContextMenuRequested, this, [this, w, pid](const QPoint& at) {
                QMenu* menu = buildPopup(pid, this, statusBar());
                if (!menu->isEmpty()) menu->exec(w->mapToGlobal(at));
                menu->deleteLater();
            });
        }
    }
}

void MainWindow::buildDocks() {
    rust::Vec<uint64_t> ids;
    if (!bridgeCall(statusBar(), [&] { ids = provider_ids(); })) return;
    std::vector<std::pair<uint64_t, ProviderInfo>> infos;
    for (uint64_t pid : ids) {
        ProviderInfo info;
        if (bridgeCall(statusBar(), [&] { info = provider_info(pid); })) infos.emplace_back(pid, std::move(info));
    }
    // ADS takes the central widget only as the first dock added.
    std::stable_partition(infos.begin(), infos.end(), [](const auto& p) { return p.second.central; });
    bool haveCentral = false;
    for (auto& [pid, info] : infos) {
        auto* dock = new ads::CDockWidget(m_dockManager, qs(info.title));
        dock->setWidget(createProviderView(pid, info.kind, statusBar(), dock));
        m_providers.insert(dock, static_cast<int64_t>(pid));
        m_positions.insert(dock, info.position);
        m_viewNames.insert(dock, QString::fromLatin1(viewName(info.kind)));
        if (info.central && !haveCentral && m_dockManager->setCentralWidget(dock)) {
            haveCentral = true;
            m_areaNames.insert(dock, QStringLiteral("Central"));
            continue;
        }
        m_areaNames.insert(dock, QString::fromLatin1(placementFor(info.position).name));
        placeDock(dock, info.position);
        if (!info.visible) dock->toggleView(false);
    }
}

// One area per placement; later docks with the same placement tab into it.
void MainWindow::placeDock(ads::CDockWidget* dock, uint8_t position) {
    const Placement p = placementFor(position);
    if (p.area == ads::NoDockWidgetArea) {
        m_dockManager->addDockWidgetFloating(dock);
        return;
    }
    ads::CDockAreaWidget* area = m_areas.value(p.area, nullptr);
    // isHidden, not isVisible: before the window is first shown nothing is
    // "visible", but an area emptied by closing its docks is explicitly hidden.
    if (area && area->dockManager() == m_dockManager && !area->isHidden()) {
        m_dockManager->addDockWidgetTabToArea(dock, area);
    } else {
        m_areas.insert(p.area, m_dockManager->addDockWidget(p.area, dock));
    }
}

void MainWindow::showDocksRustConsidersVisible() {
    m_areas.clear();  // areas may have been rebuilt by restoreState
    for (auto it = m_providers.constBegin(); it != m_providers.constEnd(); ++it) {
        ads::CDockWidget* dock = it.key();
        ProviderInfo info;
        if (!bridgeCall(statusBar(), [&] { info = provider_info(static_cast<uint64_t>(it.value())); })) continue;
        if (!info.visible || !dock->isClosed()) continue;
        if (!dock->dockAreaWidget()) {
            placeDock(dock, m_positions.value(dock));
        }
        dock->toggleView(true);
    }
}

QStringList MainWindow::dockSummary() const {
    QStringList out;
    for (auto it = m_providers.constBegin(); it != m_providers.constEnd(); ++it) {
        QString line = QStringLiteral("%1\t%2\t%3").arg(it.key()->windowTitle(), m_areaNames.value(it.key()), m_viewNames.value(it.key()));
        // Docks sharing one open area are tabs of it (Ghidra stacks same-position providers).
        if (auto* area = it.key()->dockAreaWidget(); area && area->openDockWidgetsCount() > 1) line += QStringLiteral("\ttabbed");
        if (it.key()->isClosed()) line += QStringLiteral("\tclosed");
        out << line;
    }
    return out;
}

bool MainWindow::restoreDockGeometry(const QByteArray& state) {
    const bool ok = !state.isEmpty() && m_dockManager->restoreState(state);
    showDocksRustConsidersVisible();
    return ok;
}

ads::CDockWidget* MainWindow::dockByTitle(const QString& title) const {
    for (auto it = m_providers.constBegin(); it != m_providers.constEnd(); ++it) {
        if (it.key()->windowTitle() == title) return it.key();
    }
    return nullptr;
}

int64_t MainWindow::providerOf(ads::CDockWidget* dock) const { return m_providers.value(dock, -1); }

void MainWindow::saveLayout() {
    m_layoutSaved = true;
    const QByteArray state = m_dockManager->saveState();
    bridgeCall(statusBar(), [&] {
        set_layout_geometry(rust::Slice<const uint8_t>(reinterpret_cast<const uint8_t*>(state.constData()),
                                                       static_cast<size_t>(state.size())));
    });
    bridgeCall(statusBar(), [&] { save_tool_config(); });
}

void MainWindow::closeEvent(QCloseEvent* event) {
    saveLayout();
    QMainWindow::closeEvent(event);
}

}  // namespace ghidra_qt
