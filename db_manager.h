#ifndef DB_MANAGER_H
#define DB_MANAGER_H

#include <QString>
#include <QSqlDatabase>

class DbManager {
public:
    static DbManager& instance();
    bool connect_db(const QString& host, int port, const QString& dbName, const QString& user, const QString& password);
    void log_vault_action(const QString& fileHash, const QString& filename, qint64 size,
                          const QString& opType, const QString& nonceHex,
                          const QString& tagHex, const QString& authStatus);

private:
    DbManager() = default;
    QSqlDatabase m_db;
    bool m_connected = false;
};

#endif // DB_MANAGER_H