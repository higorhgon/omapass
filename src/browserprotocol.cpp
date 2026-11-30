#include "browserprotocol.h"

#include <QCryptographicHash>
#include <QHash>
#include <QHostAddress>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrl>

#include "browsercrypto.h"

namespace BrowserProtocol {

QString errorMessage(int code) {
    // The extension shows these as they are, in English, as KeePassXC sends
    // them.
    switch (code) {
    case DatabaseNotOpened:
        return QStringLiteral("Database not opened");
    case DatabaseHashNotReceived:
        return QStringLiteral("Database hash not available");
    case ClientPublicKeyNotReceived:
        return QStringLiteral("Client public key not received");
    case CannotDecryptMessage:
        return QStringLiteral("Cannot decrypt message");
    case ActionCancelledOrDenied:
        return QStringLiteral("Action cancelled or denied");
    case CannotEncryptMessage:
        return QStringLiteral("Message encryption failed.");
    case AssociationFailed:
        return QStringLiteral("KeePassXC association failed, try again");
    case EncryptionKeyUnrecognized:
        return QStringLiteral("Encryption key is not recognized");
    case IncorrectAction:
        return QStringLiteral("Incorrect action");
    case EmptyMessageReceived:
        return QStringLiteral("Empty message received");
    case NoUrlProvided:
        return QStringLiteral("No URL provided");
    case NoLoginsFound:
        return QStringLiteral("No logins found");
    case NoGroupsFound:
        return QStringLiteral("No groups found");
    case CannotCreateNewGroup:
        return QStringLiteral("Cannot create new group");
    case NoValidUuidProvided:
        return QStringLiteral("No valid UUID provided");
    case AccessToAllEntriesDenied:
        return QStringLiteral("Access to all entries is denied");
    case CannotUseReferences:
        return QStringLiteral("Username or password cannot contain references");
    default:
        return QStringLiteral("Unknown error");
    }
}

namespace {

QUrl asUrl(const QString &text) {
    static const QRegularExpression scheme(QStringLiteral("^[a-zA-Z][\\w+.-]*://"));
    const QString trimmed = text.trimmed();
    if (scheme.match(trimmed).hasMatch())
        return QUrl(trimmed);
    return QUrl(QStringLiteral("https://") + trimmed);
}

}

QString hostOf(const QString &url) {
    if (url.trimmed().isEmpty())
        return QString();
    return asUrl(url).host().toLower();
}

namespace {

// Stands for `*` while the URL is parsed: QUrl refuses a host with `*` in it.
const QString wildcardMark = QStringLiteral("omapasswildcard");

// KeePassXC's handleURLWithWildcards: the host, then the path, each matched
// whole, with the wildcards as any run of characters.
bool wildcardPartMatches(QString entryPart, QString sitePart, bool host) {
    if (entryPart == sitePart)
        return true;
    if (!host) {
        if (entryPart == QLatin1String("/"))
            entryPart.clear();
        if (sitePart == QLatin1String("/"))
            sitePart.clear();
    }
    if (!entryPart.contains(wildcardMark) && entryPart != sitePart)
        return false;
    // Any path when the entry names none (once both were "/" or empty, as
    // KeePassXC reaches it), and "/*" also without one.
    if (!host && (entryPart.isEmpty() || (entryPart == QLatin1Char('/') + wildcardMark && sitePart.isEmpty())))
        return true;
    QString pattern = QRegularExpression::escape(entryPart);
    pattern.replace(wildcardMark, QStringLiteral("(.*?)"));
    return QRegularExpression(QLatin1Char('^') + pattern + QLatin1Char('$')).match(sitePart).hasMatch();
}

}

bool urlMatches(const QString &entryUrl, const QString &siteUrl, bool additional, bool omitWww) {
    if (entryUrl.trimmed().isEmpty())
        return false;
    static const QRegularExpression illegal(QStringLiteral("[<>\\^`{|}]"));
    if (illegal.match(entryUrl).hasMatch())
        return false;

    QString text = entryUrl.trimmed();
    bool wildcard = false;
    if (additional) {
        if (text.size() >= 2 && text.startsWith(QLatin1Char('"')) && text.endsWith(QLatin1Char('"')))
            return QStringView(text).mid(1, text.size() - 2) == siteUrl;
        wildcard = text.contains(QLatin1Char('*'));
        if (wildcard)
            text.replace(QLatin1Char('*'), wildcardMark);
    }

    QUrl entry = asUrl(text);
    if (omitWww && entry.host().startsWith(QLatin1String("www.")))
        entry.setHost(entry.host().mid(4));
    const QUrl site = asUrl(siteUrl);
    const QString entryHost = entry.host().toLower();
    const QString siteHost = site.host().toLower();
    if (entryHost.isEmpty() || siteHost.isEmpty())
        return false;
    if (entry.port() > 0 && entry.port() != site.port())
        return false;
    if (wildcard)
        return wildcardPartMatches(entryHost, siteHost, true) && wildcardPartMatches(entry.path(), site.path(), false);
    if (siteHost == entryHost)
        return true;
    // A subdomain of the entry's host, but never of a bare top-level name
    // ("com") or of an address.
    if (!entryHost.contains(QLatin1Char('.')) || !QHostAddress(entryHost).isNull())
        return false;
    return siteHost.endsWith(QLatin1Char('.') + entryHost);
}

namespace {

// KeePassXC's EntryPlaceholders::placeholderType, reduced to whether it is
// one: braces around a known name or prefix, or around something that is.
bool isPlaceholder(const QString &text, int depth = 0) {
    if (depth > 10 || !text.startsWith(QLatin1Char('{')) || !text.endsWith(QLatin1Char('}')))
        return false;
    if (text.startsWith(QLatin1String("{S:")) || text.startsWith(QLatin1String("{REF:"))
        || text.startsWith(QLatin1String("{T-CONV:"), Qt::CaseInsensitive)
        || text.startsWith(QLatin1String("{T-REPLACE-RX:"), Qt::CaseInsensitive))
        return true;
    static const QStringList names{
        QStringLiteral("TITLE"), QStringLiteral("USERNAME"), QStringLiteral("PASSWORD"),
        QStringLiteral("NOTES"), QStringLiteral("TOTP"), QStringLiteral("TIMEOTP"), QStringLiteral("URL"),
        QStringLiteral("UUID"), QStringLiteral("URL:RMVSCM"), QStringLiteral("URL:WITHOUTSCHEME"),
        QStringLiteral("URL:SCM"), QStringLiteral("URL:SCHEME"), QStringLiteral("URL:HOST"),
        QStringLiteral("URL:PORT"), QStringLiteral("URL:PATH"), QStringLiteral("URL:QUERY"),
        QStringLiteral("URL:USERINFO"), QStringLiteral("URL:USERNAME"), QStringLiteral("URL:PASSWORD"),
        QStringLiteral("URL:FRAGMENT"), QStringLiteral("DT_SIMPLE"), QStringLiteral("DT_YEAR"),
        QStringLiteral("DT_MONTH"), QStringLiteral("DT_DAY"), QStringLiteral("DT_HOUR"),
        QStringLiteral("DT_MINUTE"), QStringLiteral("DT_SECOND"), QStringLiteral("DT_UTC_SIMPLE"),
        QStringLiteral("DT_UTC_YEAR"), QStringLiteral("DT_UTC_MONTH"), QStringLiteral("DT_UTC_DAY"),
        QStringLiteral("DT_UTC_HOUR"), QStringLiteral("DT_UTC_MINUTE"), QStringLiteral("DT_UTC_SECOND"),
        QStringLiteral("DB_DIR")};
    const QString inner = text.mid(1, text.size() - 2);
    if (names.contains(inner.toUpper()))
        return true;
    // "{{PASSWORD}}": the braces hold one.
    return isPlaceholder(inner, depth + 1);
}

}

bool containsPlaceholder(const QString &text) {
    static const QRegularExpression group(QStringLiteral("({(?>[^{}]+?|(?1))+?})"));
    static const QRegularExpression reference(
        QStringLiteral(R"(\{REF:[TUPANI]@[TUPANIO]:(?:[^{}]|\{[^}]*\})+\})"),
        QRegularExpression::CaseInsensitiveOption);
    QRegularExpressionMatchIterator matches = group.globalMatch(text);
    while (matches.hasNext()) {
        const QString found = matches.next().captured(0);
        if (isPlaceholder(found) || reference.match(found).hasMatch())
            return true;
    }
    return false;
}

QJsonObject handOverMessage(const QString &clientId, const QByteArray &clientPublicKey,
                            const QByteArray &hostPublicKey, const QByteArray &hostSecretKey) {
    return {{QStringLiteral("action"), QLatin1String(handOverAction)},
            {QStringLiteral("clientID"), clientId},
            {QStringLiteral("publicKey"), QString::fromLatin1(clientPublicKey.toBase64())},
            {QStringLiteral("hostPublicKey"), QString::fromLatin1(hostPublicKey.toBase64())},
            {QStringLiteral("hostSecretKey"), QString::fromLatin1(hostSecretKey.toBase64())}};
}

}

using namespace BrowserProtocol;

namespace {

const QString trueString = QStringLiteral("true");

bool isUuid(const QString &uuid) {
    static const QRegularExpression hex(QStringLiteral("^[0-9a-fA-F]{32}$"));
    return hex.match(uuid).hasMatch();
}

QJsonObject errorReply(const QString &action, int code) {
    QJsonObject reply;
    reply.insert(QStringLiteral("action"), action);
    reply.insert(QStringLiteral("errorCode"), QString::number(code));
    reply.insert(QStringLiteral("error"), errorMessage(code));
    return reply;
}

QByteArray fromBase64(const QJsonValue &value) {
    return QByteArray::fromBase64(value.toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
}

}

struct BrowserSession::State {
    BrowserHost *host = nullptr;
    QByteArray clientPublicKey;
    BrowserCrypto::KeyPair keys;
    struct Association {
        QString id;
        QString key;
    };
    QHash<QString, Association> associations;
    struct EntryRef {
        QString database;
        QString uuid;
    };
    QHash<QString, EntryRef> delivered;
    quint64 exchange = 0;

    QString entryId(const QString &database, const QString &uuid) {
        const EntryRef entry{database, uuid.toLower()};
        QString id = entry.uuid;
        while (delivered.contains(id)) {
            const auto previous = delivered.value(id);
            if (previous.database == database && previous.uuid == entry.uuid)
                return id;
            // Imported entries in different databases can share a native UUID.
            id = QString::fromLatin1(QCryptographicHash::hash(database.toUtf8() + id.toLatin1(),
                                     QCryptographicHash::Sha256).toHex().left(32));
        }
        delivered.insert(id, entry);
        return id;
    }

    // The decrypted message of `request`, or empty when it has none or it
    // does not open.
    QJsonObject decode(const QJsonObject &request) const {
        if (clientPublicKey.isEmpty())
            return QJsonObject();
        QByteArray plain;
        if (!BrowserCrypto::open(fromBase64(request.value(QStringLiteral("message"))),
                                 fromBase64(request.value(QStringLiteral("nonce"))), clientPublicKey,
                                 keys.secretKey, &plain))
            return QJsonObject();
        return QJsonDocument::fromJson(plain).object();
    }

    QJsonObject encrypted(const QString &action, const QJsonObject &request,
                          const QJsonObject &params = QJsonObject()) const {
        const QByteArray nonce =
            BrowserCrypto::incremented(fromBase64(request.value(QStringLiteral("nonce"))));
        const QString nonceText = QString::fromLatin1(nonce.toBase64());

        QJsonObject message = params;
        message.insert(QStringLiteral("version"), QLatin1String(hostVersion));
        message.insert(QStringLiteral("success"), trueString);
        message.insert(QStringLiteral("nonce"), nonceText);

        const QByteArray sealed = BrowserCrypto::seal(QJsonDocument(message).toJson(QJsonDocument::Compact),
                                                      nonce, clientPublicKey, keys.secretKey);
        if (sealed.isEmpty())
            return errorReply(action, CannotEncryptMessage);

        QJsonObject reply;
        reply.insert(QStringLiteral("action"), action);
        reply.insert(QStringLiteral("message"), QString::fromLatin1(sealed.toBase64()));
        reply.insert(QStringLiteral("nonce"), nonceText);
        const QString requestId = request.value(QStringLiteral("requestID")).toString();
        if (!requestId.isEmpty())
            reply.insert(QStringLiteral("requestID"), requestId);
        return reply;
    }
};

BrowserSession::BrowserSession(BrowserHost *host) : d(std::make_shared<State>()) {
    d->host = host;
}

BrowserSession::~BrowserSession() = default;

QByteArray BrowserSession::hostPublicKey() const {
    return d->keys.publicKey;
}

void BrowserSession::handle(const QJsonObject &request, const Reply &reply) {
    if (request.isEmpty()) {
        reply(errorReply(QString(), EmptyMessageReceived));
        return;
    }
    const QString action = request.value(QStringLiteral("action")).toString();
    if (action.isEmpty()) {
        reply(errorReply(action, IncorrectAction));
        return;
    }

    State &s = *d;
    BrowserHost *host = s.host;
    // Answers given later go through here, and only while the session lives.
    const std::weak_ptr<State> alive = d;
    const auto later = [alive, reply, exchange = s.exchange](const std::function<QJsonObject(State &)> &build) {
        if (const auto state = alive.lock(); state && state->exchange == exchange)
            reply(build(*state));
    };

    if (action == QLatin1String(handOverAction)) {
        const QByteArray publicKey = fromBase64(request.value(QStringLiteral("publicKey")));
        const QByteArray hostPublic = fromBase64(request.value(QStringLiteral("hostPublicKey")));
        const Secret hostSecret(fromBase64(request.value(QStringLiteral("hostSecretKey"))));
        if (publicKey.size() != BrowserCrypto::keyBytes || hostSecret.bytes().size() != BrowserCrypto::keyBytes
            || BrowserCrypto::publicKeyOf(hostSecret) != hostPublic)
            return;
        ++s.exchange;
        s.associations.clear();
        s.delivered.clear();
        s.clientPublicKey = publicKey;
        s.keys = {hostPublic, hostSecret};
        return;
    }

    if (action == QLatin1String("change-public-keys")) {
        const QByteArray publicKey = fromBase64(request.value(QStringLiteral("publicKey")));
        const QByteArray nonce = fromBase64(request.value(QStringLiteral("nonce")));
        if (publicKey.size() != BrowserCrypto::keyBytes || nonce.size() != BrowserCrypto::nonceBytes) {
            reply(errorReply(action, ClientPublicKeyNotReceived));
            return;
        }
        ++s.exchange;
        s.associations.clear();
        s.delivered.clear();
        s.clientPublicKey = publicKey;
        s.keys = BrowserCrypto::generateKeyPair();

        QJsonObject answer;
        answer.insert(QStringLiteral("action"), action);
        answer.insert(QStringLiteral("version"), QLatin1String(hostVersion));
        answer.insert(QStringLiteral("publicKey"), QString::fromLatin1(s.keys.publicKey.toBase64()));
        answer.insert(QStringLiteral("nonce"),
                      QString::fromLatin1(BrowserCrypto::incremented(nonce).toBase64()));
        answer.insert(QStringLiteral("success"), trueString);
        reply(answer);
        return;
    }

    if (s.clientPublicKey.isEmpty()) {
        reply(errorReply(action, ClientPublicKeyNotReceived));
        return;
    }
    if (!host->unlocked()) {
        const QJsonValue trigger = request.value(QStringLiteral("triggerUnlock"));
        if (trigger.toBool() || trigger.toString() == trueString)
            host->showUnlock();
        reply(errorReply(action, DatabaseNotOpened));
        return;
    }

    const QJsonObject message = s.decode(request);
    // generate-password used to come without a message, and still may.
    if (message.isEmpty() && action != QLatin1String("generate-password")) {
        reply(errorReply(action, CannotDecryptMessage));
        return;
    }
    const auto field = [&](const char *name) { return message.value(QLatin1String(name)).toString(); };
    const QString hash = host->databaseHash();

    if (action == QLatin1String("get-databasehash")) {
        if (hash.isEmpty()) {
            reply(errorReply(action, DatabaseHashNotReceived));
            return;
        }
        reply(s.encrypted(action, request, {{QStringLiteral("hash"), hash},
                                          {QStringLiteral("hashes"), QJsonArray::fromStringList(host->databaseHashes())}}));
        return;
    }

    if (action == QLatin1String("associate")) {
        const QString key = field("key");
        if (key.isEmpty() || fromBase64(key) != s.clientPublicKey) {
            reply(errorReply(action, AssociationFailed));
            return;
        }
        const QString idKey = field("idKey").isEmpty() ? key : field("idKey");
        host->associate(idKey, [later, action, request, hash, idKey](const QString &id) {
            later([=](State &state) {
                if (id.isEmpty())
                    return errorReply(action, ActionCancelledOrDenied);
                if (hash.isEmpty() || state.host->databaseHash() != hash)
                    return errorReply(action, AssociationFailed);
                state.associations.insert(hash, {id, idKey});
                return state.encrypted(action, request,
                                       {{QStringLiteral("hash"), hash}, {QStringLiteral("id"), id}});
            });
        });
        return;
    }

    if (action == QLatin1String("test-associate")) {
        const QString id = field("id");
        const QString key = field("key");
        if (id.isEmpty() || key.isEmpty()) {
            reply(errorReply(action, DatabaseNotOpened));
            return;
        }
        for (const QString &database : host->databaseHashes()) {
            if (!database.isEmpty() && host->keyForDatabase(database, id) == key) {
                s.associations.insert(database, {id, key});
                reply(s.encrypted(action, request, {{QStringLiteral("hash"), database}, {QStringLiteral("id"), id}}));
                return;
            }
        }
        reply(errorReply(action, AssociationFailed));
        return;
    }

    if (action == QLatin1String("lock-database")) {
        host->lock();
        reply(s.encrypted(action, request));
        return;
    }

    if (action == QLatin1String("generate-password")) {
        const Secret password = host->generatePassword();
        if (password.isEmpty()) {
            reply(errorReply(action, ActionCancelledOrDenied));
            return;
        }
        reply(s.encrypted(action, request, {{QStringLiteral("password"), password.toString()}}));
        return;
    }

    // Everything below hands out or changes what is in the vault.
    QStringList authorized;
    for (const QString &database : host->databaseHashes()) {
        const auto association = s.associations.constFind(database);
        if (association != s.associations.cend() && host->keyForDatabase(database, association->id) == association->key)
            authorized.append(database);
    }
    const QString uuid = field("uuid").toLower();
    const auto entry = s.delivered.value(uuid, {hash, uuid});
    QString target = (action == QLatin1String("get-totp") || action == QLatin1String("set-login"))
                         ? entry.database : hash;
    if (action == QLatin1String("set-login") && field("uuid").isEmpty() && !authorized.contains(hash)) {
        QStringList candidates;
        for (const auto &database : authorized)
            if (s.associations.value(database).id == field("id"))
                candidates.append(database);
        if (candidates.size() == 1)
            target = candidates.first();
    }
    const bool search = action == QLatin1String("get-logins");
    if (authorized.isEmpty() || (!search && !authorized.contains(target))) {
        reply(errorReply(action, AssociationFailed));
        return;
    }

    if (action == QLatin1String("get-logins")) {
        BrowserLoginQuery query;
        query.databases = authorized;
        for (const auto &value : message.value(QStringLiteral("keys")).toArray()) {
            const auto item = value.toObject();
            const QString id = item.value(QStringLiteral("id")).toString();
            const QString key = item.value(QStringLiteral("key")).toString();
            if (id.isEmpty() || key.isEmpty())
                continue;
            for (const QString &database : host->databaseHashes()) {
                if (host->keyForDatabase(database, id) == key && !query.databases.contains(database)) {
                    query.databases.append(database);
                    s.associations.insert(database, {id, key});
                }
            }
        }
        for (const QString &database : std::as_const(query.databases)) {
            const QString id = s.associations.value(database).id;
            if (!id.isEmpty() && !query.keyIds.contains(id))
                query.keyIds.append(id);
        }
        query.url = field("url");
        query.submitUrl = field("submitUrl");
        query.httpAuth = field("httpAuth") == trueString;
        if (query.url.isEmpty()) {
            reply(errorReply(action, NoUrlProvided));
            return;
        }
        const QString id = field("id");
        host->findLogins(query, [later, action, request, hash, id](const QVector<BrowserLogin> &logins) {
            later([=](State &state) {
                if (logins.isEmpty())
                    return errorReply(action, NoLoginsFound);
                QJsonArray entries;
                for (const BrowserLogin &login : logins) {
                    const QString uuid = state.entryId(login.databaseHash.isEmpty() ? hash : login.databaseHash, login.uuid);
                    QJsonObject entry{{QStringLiteral("login"), login.login},
                                      {QStringLiteral("name"), login.name},
                                      {QStringLiteral("password"), login.password.toString()},
                                      {QStringLiteral("uuid"), uuid},
                                      {QStringLiteral("group"), login.group}};
                    if (!login.totp.isEmpty())
                        entry.insert(QStringLiteral("totp"), login.totp);
                    if (!login.skipAutoSubmit.isEmpty())
                        entry.insert(QStringLiteral("skipAutoSubmit"), login.skipAutoSubmit);
                    entries.append(entry);
                }
                return state.encrypted(action, request,
                                       {{QStringLiteral("count"), entries.size()},
                                        {QStringLiteral("entries"), entries},
                                        {QStringLiteral("hash"), hash},
                                        {QStringLiteral("id"), id}});
            });
        });
        return;
    }

    if (action == QLatin1String("get-totp")) {
        if (!isUuid(uuid)) {
            reply(errorReply(action, NoValidUuidProvided));
            return;
        }
        if (!s.delivered.contains(uuid)) {
            reply(errorReply(action, NoLoginsFound));
            return;
        }
        host->databaseTotp(target, entry.uuid, [later, action, request](const QString &code) {
            later([=](State &state) {
                return state.encrypted(action, request, {{QStringLiteral("totp"), code}});
            });
        });
        return;
    }

    if (action == QLatin1String("set-login")) {
        BrowserSaveRequest save;
        save.databaseHash = target;
        save.url = field("url");
        save.submitUrl = field("submitUrl");
        save.login = field("login");
        save.password = Secret(field("password"));
        save.group = field("group");
        save.groupUuid = field("groupUuid");
        save.uuid = entry.uuid;
        if (save.url.isEmpty()) {
            reply(errorReply(action, NoUrlProvided));
            return;
        }
        if (containsPlaceholder(save.login) || containsPlaceholder(save.password.toString())) {
            reply(errorReply(action, CannotUseReferences));
            return;
        }
        if (!save.uuid.isEmpty() && !isUuid(save.uuid)) {
            reply(errorReply(action, NoValidUuidProvided));
            return;
        }
        host->saveLogin(save, [later, action, request, hash = target](bool saved) {
            later([=](State &state) {
                return state.encrypted(action, request,
                                       {{QStringLiteral("count"), QJsonValue::Null},
                                        {QStringLiteral("entries"), QJsonValue::Null},
                                        {QStringLiteral("error"), saved ? QStringLiteral("success")
                                                                        : QStringLiteral("error")},
                                        {QStringLiteral("hash"), hash}});
            });
        });
        return;
    }

    if (action == QLatin1String("get-database-groups")) {
        const QJsonArray groups = host->groups();
        if (groups.isEmpty()) {
            reply(errorReply(action, NoGroupsFound));
            return;
        }
        reply(s.encrypted(action, request,
                          {{QStringLiteral("groups"), QJsonObject{{QStringLiteral("groups"), groups}}}}));
        return;
    }

    if (action == QLatin1String("create-new-group")) {
        const QString path = field("groupName");
        if (path.trimmed().isEmpty()) {
            reply(errorReply(action, CannotCreateNewGroup));
            return;
        }
        host->createGroup(path, [later, action, request](const QString &name, const QString &uuid) {
            later([=](State &state) {
                if (name.isEmpty() || uuid.isEmpty())
                    return errorReply(action, CannotCreateNewGroup);
                return state.encrypted(action, request,
                                       {{QStringLiteral("name"), name}, {QStringLiteral("uuid"), uuid}});
            });
        });
        return;
    }

    // Every entry's title and URL: off in KeePassXC unless the user turns it
    // on, and omapass has no such setting, so it answers as KeePassXC does
    // by default.
    if (action == QLatin1String("get-database-entries")) {
        reply(errorReply(action, AccessToAllEntriesDenied));
        return;
    }

    reply(errorReply(action, IncorrectAction));
}
