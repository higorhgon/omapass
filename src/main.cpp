#include <QCoreApplication>
#include <QFile>
#include <QFont>
#include <QGuiApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQmlError>
#include <QQuickImageProvider>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QStandardPaths>
#include <QTextStream>
#include <QTimer>
#include <QUrl>

#include "appcontroller.h"
#include "linkhints.h"
#include "browserproxy.h"
#include "clipboard.h"
#include "config.h"
#include "generator.h"
#include "i18n.h"
#include "kdbx2pass.h"
#include "hyprrounding.h"
#include "palette.h"
#include "portalfilepicker.h"
#include "process.h"
#include "sessionlock.h"
#include "siteicons.h"
#include "sshagent.h"
#include "sshaskpass.h"
#include "systemtheme.h"
#include "updater.h"
#include "windowprivacy.h"

#ifdef Q_OS_WIN
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace {

const auto applicationVersion = QStringLiteral("1.6.0");

// What omapass needs from the system, and what each thing is for. The list
// is here rather than in each backend because the point of `--doctor` is to
// answer "why does this not show up?" in one place — with three CLIs, a
// keyring, a clipboard and a wordlist in play, that question came up often
// enough to deserve an answer that does not need reading the README.
struct Tool {
    const char *program;
    const char *purposeKey;
};

const Tool tools[] = {
    {"gpg", "cli.doctor_gpg"},
    {"pass", "cli.doctor_pass"},
    {"op", "cli.doctor_op"},
    {"secret-tool", "cli.doctor_secret_tool"},
    {"script", "cli.doctor_script"},
    {"wl-copy", "cli.doctor_wl_copy"},
    {"fd", "cli.doctor_fd"},
};

void printDoctor(QTextStream &out) {
    const AppConfig config = Config::load();
    Generator::configure(config.wordlist, config.language);

    out << I18n::t(QStringLiteral("cli.version"), QStringLiteral("version"), applicationVersion)
        << "\n\n";

    const QString missing = I18n::t(QStringLiteral("cli.doctor_missing"));
    for (const Tool &tool : tools) {
        const QString program = QString::fromLatin1(tool.program);
        const QString found = program == QLatin1String("fd")
            ? findFdExecutable() : QStandardPaths::findExecutable(program);
        out << QStringLiteral("%1 %2 %3\n")
                   .arg(program, -14)
                   .arg(found.isEmpty() ? missing : found, -34)
                   .arg(I18n::t(QString::fromLatin1(tool.purposeKey)));
    }

    const QString wordlist = Generator::wordlistPath();
    out << QStringLiteral("%1 %2 %3\n")
               .arg(I18n::t(QStringLiteral("cli.doctor_wordlist_name")), -14)
               .arg(wordlist.isEmpty() ? missing : wordlist, -34)
               .arg(I18n::t(QStringLiteral("cli.doctor_wordlist")));
}

void printHelp(QTextStream &out) {
    out << I18n::t(QStringLiteral("cli.help_title")) << "\n\n"
        << I18n::t(QStringLiteral("cli.help_usage_header")) << '\n'
        << I18n::t(QStringLiteral("cli.help_usage_line")) << '\n'
        << "  omapass --kdbx2pass <banco.kdbx> <KEYID1> [KEYID2...]\n\n"
        << I18n::t(QStringLiteral("cli.help_options_header")) << '\n'
        << "  -v, --version      " << I18n::t(QStringLiteral("cli.help_version")) << '\n'
        << "  -h, --help         " << I18n::t(QStringLiteral("cli.help_help")) << '\n'
        << "  --doctor           " << I18n::t(QStringLiteral("cli.help_doctor")) << '\n'
        << "  --ssh-askpass      " << I18n::t(QStringLiteral("cli.help_ssh_askpass")) << '\n'
        << "  --install-ssh-agent\n"
        << "                     " << I18n::t(QStringLiteral("cli.help_install_ssh_agent")) << '\n'
        << "  --uninstall-ssh-agent\n"
        << "                     " << I18n::t(QStringLiteral("cli.help_uninstall_ssh_agent")) << '\n'
        << "  --install-ssh-askpass\n"
        << "                     " << I18n::t(QStringLiteral("cli.help_install_ssh_askpass")) << '\n'
        << "  --uninstall-ssh-askpass\n"
        << "                     " << I18n::t(QStringLiteral("cli.help_uninstall_ssh_askpass")) << '\n'
        << "  --kdbx2pass        " << I18n::t(QStringLiteral("cli.help_kdbx2pass_1")) << '\n'
        << "                     " << I18n::t(QStringLiteral("cli.help_kdbx2pass_2")) << '\n';
}

// The command-line modes never open a window, so they run under a plain
// QCoreApplication and return before any GUI is constructed.
int runCommandLine(int argc, char *argv[], const QStringList &args, bool *handled) {
    *handled = true;

    QCoreApplication app(argc, argv);
    QTextStream out(stdout);
    QTextStream err(stderr);

    const QString command = args.at(1);
    if (command == QStringLiteral("-v") || command == QStringLiteral("--version")) {
        out << I18n::t(QStringLiteral("cli.version"), QStringLiteral("version"), applicationVersion)
            << '\n';
        return 0;
    }

    if (command == QStringLiteral("-h") || command == QStringLiteral("--help")) {
        printHelp(out);
        return 0;
    }

    if (command == QStringLiteral("--doctor")) {
        printDoctor(out);
        return 0;
    }

    if (command == QStringLiteral("--install-ssh-agent")) {
        QStringList written;
        QString error;
        if (!SshAgent::installSetup(&written, &error)) {
            err << "omapass --install-ssh-agent: " << error << '\n';
            return 1;
        }
        out << I18n::t(QStringLiteral("ssh.agent_setup_installed")) << '\n';
        for (const QString &file : std::as_const(written))
            out << "  " << file << '\n';
        return 0;
    }

    if (command == QStringLiteral("--uninstall-ssh-agent")) {
        QStringList removed;
        QString error;
        if (!SshAgent::uninstallSetup(&removed, &error)) {
            err << "omapass --uninstall-ssh-agent: " << error << '\n';
            return 1;
        }
        out << I18n::t(QStringLiteral("ssh.agent_setup_uninstalled")) << '\n';
        for (const QString &file : std::as_const(removed))
            out << "  " << file << '\n';
        return 0;
    }

    if (command == QStringLiteral("--install-ssh-askpass")) {
        QStringList written;
        QString error;
        if (!SshAskpass::install(&written, &error)) {
            err << "omapass --install-ssh-askpass: " << error << '\n';
            return 1;
        }
        out << I18n::t(QStringLiteral("ssh.askpass_installed")) << '\n';
        for (const QString &file : std::as_const(written))
            out << "  " << file << '\n';
        return 0;
    }

    if (command == QStringLiteral("--uninstall-ssh-askpass")) {
        QStringList removed;
        QString error;
        if (!SshAskpass::uninstall(&removed, &error)) {
            err << "omapass --uninstall-ssh-askpass: " << error << '\n';
            return 1;
        }
        out << I18n::t(QStringLiteral("ssh.askpass_uninstalled")) << '\n';
        for (const QString &file : std::as_const(removed))
            out << "  " << file << '\n';
        return 0;
    }

    if (command == QStringLiteral("--kdbx2pass")) {
        if (args.size() < 4) {
            err << I18n::t(QStringLiteral("cli.kdbx2pass_usage")) << '\n';
            return 1;
        }

        const QString error = Kdbx2Pass::run(args.at(2), args.mid(3));
        if (!error.isEmpty()) {
            err << "omapass --kdbx2pass: " << error << '\n';
            return 1;
        }
        return 0;
    }

    *handled = false;
    return 0;
}

}

int main(int argc, char *argv[]) {
    // Started by a browser as the KeePassXC-Browser extension's native
    // messaging host: relay, and nothing else — no config written, no window.
    {
        QStringList args;
        for (int i = 0; i < argc; ++i)
            args.append(QString::fromLocal8Bit(argv[i]));
        if (BrowserProxy::isProxyInvocation(args))
            return BrowserProxy::run(argc, argv);
        if (SshAskpass::isInvocation(args))
            return SshAskpass::run(argc, argv, args);
    }

    Config::ensureConfigExists();
    const AppConfig config = Config::load();
    I18n::load(config.language);

    QStringList args;
    args.reserve(argc);
    for (int i = 0; i < argc; ++i)
        args.append(QString::fromLocal8Bit(argv[i]));

    QString initialDatabase;
    if (args.size() > 1) {
        if (args.at(1).startsWith(QLatin1Char('-'))) {
            bool handled = false;
            const int status = runCommandLine(argc, argv, args, &handled);
            if (handled)
                return status;
        } else {
            initialDatabase = args.at(1);
        }
    }

    // Set before the application exists: Qt registers the app ID with the
    // desktop portal while QGuiApplication is being constructed, and the
    // portal refuses a second registration made afterwards.
    QGuiApplication::setDesktopFileName(QStringLiteral("omapass"));

    QGuiApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("omapass"));
    app.setApplicationVersion(applicationVersion);
    app.setOrganizationName(QStringLiteral("omapass"));
    // The icon theme has it where omapass is installed as a package; the
    // copy inside the binary is for where there is no theme (Windows, a
    // portable build).
    app.setWindowIcon(QIcon::fromTheme(QStringLiteral("omapass"),
                                       QIcon(QStringLiteral(":/omapass.png"))));

    // Basic rather than Material: every control here is drawn against the
    // Omarchy palette, and Material's own chrome (filled text containers,
    // floating placeholder labels) fights that instead of helping.
    QQuickStyle::setStyle(QStringLiteral("Basic"));

    // Omarchy's Glassy and Transparent windows need a window that can be
    // see-through, and the buffer is picked when the window is made; the
    // backdrop stays opaque until the theme says otherwise.
#if !defined(Q_OS_WIN) && !defined(Q_OS_MACOS)
    QQuickWindow::setDefaultAlphaBuffer(true);
#endif

    // Wordlist for the passphrase generator; needs the application object for
    // the paths it searches, so it comes after the one above.
    Generator::configure(config.wordlist, config.language);

    SystemTheme systemTheme(&app);
    Palette palette(config.themeOverrides, &app);
    palette.setSystemDarkMode(systemTheme.darkMode());
    HyprRounding rounding(&app);
    QObject::connect(&rounding, &HyprRounding::radiusChanged, &palette, &Palette::setRadius);
    QObject::connect(&systemTheme, &SystemTheme::darkModeChanged, &palette,
                     &Palette::setSystemDarkMode);

    // The interface draws with the desktop's own interface font, like the
    // rest of Omarchy's apps; only secrets (a generated password, a one-time
    // code) name the monospace family, through `systemTheme.monoFamily`,
    // where telling l from 1 from I matters. Its size follows the desktop
    // text scale, which keeps the chrome (menus, dialogs) growing with the
    // rest.
    const QFont interfaceFont = app.font();
    const qreal basePointSize = interfaceFont.pointSizeF() > 0 ? interfaceFont.pointSizeF() : 11.0;
    const auto applyInterfaceFont = [&app, interfaceFont, basePointSize](qreal textScale) {
        QFont scaled = interfaceFont;
        scaled.setPointSizeF(basePointSize * textScale);
        app.setFont(scaled);
    };
    applyInterfaceFont(systemTheme.textScale());
    QObject::connect(&systemTheme, &SystemTheme::textScaleChanged, &app,
                     [applyInterfaceFont](qreal textScale) { applyInterfaceFont(textScale); });

    // Closes omapass entirely when the desktop session locks — an unlocked
    // vault should never sit behind the lock screen. Auto-lock by
    // inactivity (AppController) instead returns to the database list, a
    // softer response for a machine nobody else can reach.
    SessionLockWatcher sessionLock(&app);
    QObject::connect(&sessionLock, &SessionLockWatcher::locked, &app, &QGuiApplication::quit);

    // A password still waiting on its countdown goes with omapass, however
    // it ends — the session lock above included.
    QObject::connect(&app, &QCoreApplication::aboutToQuit, &app, []() { Clipboard::clearPending(); });

    AppController controller(config);
    if (!initialDatabase.isEmpty())
        controller.openDatabasePath(initialDatabase);
    LinkHints linkHints;
    PortalFilePicker filePicker;
    Strings strings;
    Updater updater(&app);

    // `image://siteicon/<key>`: the list's site icons, read from the cache.
    class SiteIconProvider : public QQuickImageProvider {
    public:
        explicit SiteIconProvider(const SiteIcons *icons)
            : QQuickImageProvider(QQuickImageProvider::Image), m_icons(icons) {}
        QImage requestImage(const QString &id, QSize *size, const QSize &) override {
            const QImage image = m_icons->image(id);
            if (size)
                *size = image.size();
            return image;
        }

    private:
        const SiteIcons *m_icons;
    };

    // `image://entryicon/<key>`: the icons the user chose, from memory.
    class EntryIconProvider : public QQuickImageProvider {
    public:
        explicit EntryIconProvider(const EntryIcons *icons)
            : QQuickImageProvider(QQuickImageProvider::Image), m_icons(icons) {}
        QImage requestImage(const QString &id, QSize *size, const QSize &) override {
            const QImage image = m_icons->image(id);
            if (size)
                *size = image.size();
            return image;
        }

    private:
        const EntryIcons *m_icons;
    };

    QQmlApplicationEngine engine;
    QStringList loadProblems;
    QObject::connect(&engine, &QQmlApplicationEngine::warnings, &app,
                     [&loadProblems](const QList<QQmlError> &warnings) {
        for (const QQmlError &warning : warnings) {
            qWarning().noquote() << warning.toString();
            loadProblems.append(warning.toString());
        }
    });

    engine.rootContext()->setContextProperty(QStringLiteral("linkHints"), &linkHints);
    engine.rootContext()->setContextProperty(QStringLiteral("controller"), &controller);
    // Deliberately not named "palette": Qt Quick Controls already give every
    // control a `palette` property, which would shadow the context property
    // inside them.
    engine.rootContext()->setContextProperty(QStringLiteral("theme"), &palette);
    engine.rootContext()->setContextProperty(QStringLiteral("systemTheme"), &systemTheme);
    engine.rootContext()->setContextProperty(QStringLiteral("i18n"), &strings);
    engine.rootContext()->setContextProperty(QStringLiteral("filePicker"), &filePicker);
    engine.rootContext()->setContextProperty(QStringLiteral("updater"), &updater);
    // The engine owns the provider and goes before the controller does.
    engine.addImageProvider(QStringLiteral("siteicon"), new SiteIconProvider(controller.siteIcons()));
    engine.addImageProvider(QStringLiteral("entryicon"), new EntryIconProvider(controller.entryIcons()));

    engine.load(QUrl(QStringLiteral("qrc:/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        qCritical() << "Could not load the omapass interface; resource available:"
                    << QFile::exists(QStringLiteral(":/Main.qml"));
#ifdef Q_OS_WIN
        // A Windows GUI program has no console, so without this a failure to
        // start is a process that simply never shows a window.
        const QString text = QStringLiteral("Could not load the omapass interface.\n\n")
            + loadProblems.join(QLatin1Char('\n')).left(1500);
        MessageBoxW(nullptr, reinterpret_cast<const wchar_t *>(text.utf16()), L"omapass",
                    MB_OK | MB_ICONERROR);
#endif
        return -1;
    }

    if (auto *window = qobject_cast<QWindow *>(engine.rootObjects().first()))
        WindowPrivacy::excludeFromCapture(window);

    if (Updater::supported())
        QTimer::singleShot(3000, &updater, [&updater]() { updater.checkForUpdates(false); });

    return app.exec();
}
