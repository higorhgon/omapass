QT += core gui qml quick quickcontrols2 concurrent network

# D-Bus is how the app follows the Linux desktop (the freedesktop portal for
# light/dark and text size, logind for the session lock). Where Qt has none
# (Windows), those two simply have nothing to listen to.
qtHaveModule(dbus) {
    QT += dbus
    DEFINES += OMAPASS_HAS_DBUS
}

CONFIG += c++20 release link_pkgconfig
# Botan 3 where the distribution has it (Arch), Botan 2 where it does not
# (Ubuntu 24.04 LTS ships 2.19). Everything omapass asks of Botan exists in
# both; the two calls whose spelling changed are handled in bwcrypto.cpp.
packagesExist(botan-3) {
    PKGCONFIG += botan-3
} else {
    PKGCONFIG += botan-2
}
TARGET = omapass
TEMPLATE = app

macx {
    TARGET = Omapass
    QMAKE_TARGET_BUNDLE_PREFIX = io.github.higorhgon
    LIBS += -lz -framework AppKit
    OBJECTIVE_SOURCES += src/windowprivacy_mac.mm
} else {
    PKGCONFIG += zlib
    SOURCES += src/windowprivacy.cpp
}

HEADERS += \
    src/linkhints.h \
    src/appcontroller.h \
    src/bitwardenjson.h \
    src/bitwardenlogin.h \
    src/bitwardenvault.h \
    src/bwaccount.h \
    src/bwapi.h \
    src/bwcrypto.h \
    src/bwsync.h \
    src/browsercrypto.h \
    src/browserintegration.h \
    src/browsermanifests.h \
    src/browserprotocol.h \
    src/browserproxy.h \
    src/browserserver.h \
    src/browserstore.h \
    src/browseroptions.h \
    src/clipboard.h \
    src/config.h \
    src/entryicons.h \
    src/entryrowsmodel.h \
    src/filter.h \
    src/generator.h \
    src/history.h \
    src/i18n.h \
    src/iconchoice.h \
    src/kdbx.h \
    src/keepassvault.h \
    src/kdbx2pass.h \
    src/onepasswordlogin.h \
    src/onepasswordvault.h \
    src/opjson.h \
    src/hyprrounding.h \
    src/palette.h \
    src/portalfilepicker.h \
    src/passstore.h \
    src/passvault.h \
    src/pin.h \
    src/process.h \
    src/secret.h \
    src/sessionlock.h \
    src/siteicons.h \
    src/sshagent.h \
    src/sshaskpass.h \
    src/systemtheme.h \
    src/totp.h \
    src/updater.h \
    src/vault.h \
    src/windowprivacy.h

SOURCES += \
    src/main.cpp \
    src/linkhints.cpp \
    src/appcontroller.cpp \
    src/bitwardenjson.cpp \
    src/bitwardenlogin.cpp \
    src/bitwardenvault.cpp \
    src/bwaccount.cpp \
    src/bwapi.cpp \
    src/bwcrypto.cpp \
    src/bwsync.cpp \
    src/browsercrypto.cpp \
    src/browserintegration.cpp \
    src/browsermanifests.cpp \
    src/browserprotocol.cpp \
    src/browserproxy.cpp \
    src/browserserver.cpp \
    src/browserstore.cpp \
    src/clipboard.cpp \
    src/config.cpp \
    src/entryicons.cpp \
    src/entryrowsmodel.cpp \
    src/filter.cpp \
    src/generator.cpp \
    src/history.cpp \
    src/i18n.cpp \
    src/iconchoice.cpp \
    src/kdbx.cpp \
    src/keepassvault.cpp \
    src/kdbx2pass.cpp \
    src/onepasswordlogin.cpp \
    src/onepasswordvault.cpp \
    src/opjson.cpp \
    src/hyprrounding.cpp \
    src/palette.cpp \
    src/portalfilepicker.cpp \
    src/passstore.cpp \
    src/passvault.cpp \
    src/pin.cpp \
    src/process.cpp \
    src/secret.cpp \
    src/sessionlock.cpp \
    src/siteicons.cpp \
    src/sshagent.cpp \
    src/sshaskpass.cpp \
    src/systemtheme.cpp \
    src/totp.cpp \
    src/updater.cpp \
    src/vault.cpp

RESOURCES += src/resources.qrc

win32 {
    LIBS += -luser32
    # The icon of omapass.exe itself (Explorer, taskbar, shortcuts).
    RC_ICONS = icons/omapass.ico
    QMAKE_TARGET_PRODUCT = omapass
    QMAKE_TARGET_DESCRIPTION = omapass
}
