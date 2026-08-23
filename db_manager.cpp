#include "db_manager.h"
#include <QSqlQuery>
#include <QSqlError>
#include <QFile>
#include <QTextStream>
#include <QDateTime>

DbManager& DbManager::instance() {
    static DbManager inst;
    return inst;
}

bool DbManager::connect_db(const QString& host, int port, const QString& dbName, const QString& user, const QString& password) {
    m_db = QSqlDatabase::addDatabase("QPSQL");
    m_db.setHostName(host);
    m_db.setPort(port);
    m_db.setDatabaseName(dbName);
    m_db.setUserName(user);
    m_db.setPassword(password);
    m_connected = m_db.open();
    return m_connected;
}

void DbManager::log_vault_action(const QString& fileHash, const QString& filename, qint64 size,
                                const QString& opType, const QString& nonceHex,
                                const QString& tagHex, const QString& authStatus)
{
    // 1. Direct PostgreSQL Insert if connection is live
    if (m_connected && m_db.isOpen()) {
        QSqlQuery q;
        q.prepare("INSERT INTO vault_audit_log (filename_hash, original_filename, file_size_bytes, "
                  "operation_type, ascon_nonce_hex, ascon_tag_hex, auth_status) "
                  "VALUES (:hash, :fname, :size, :op, :nonce, :tag, :status)");
        q.bindValue(":hash", fileHash);
        q.bindValue(":fname", filename);
        q.bindValue(":size", size);
        q.bindValue(":op", opType);
        q.bindValue(":nonce", nonceHex);
        q.bindValue(":tag", tagHex);
        q.bindValue(":status", authStatus);
        q.exec();
    }

    // 2. Persistent Offline Fallback SQL script
    QFile f("vault_offline_sync.sql");
    if (f.open(QIODevice::Append | QIODevice::Text)) {
        QTextStream out(&f);
        out << "INSERT INTO vault_audit_log (filename_hash, original_filename, file_size_bytes, "
            << "operation_type, ascon_nonce_hex, ascon_tag_hex, auth_status) VALUES ('"
            << fileHash << "', '" << filename << "', " << size << ", '" << opType << "', '"
            << nonceHex << "', '" << tagHex << "', '" << authStatus << "');\n";
    }
}