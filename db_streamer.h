#ifndef DB_STREAMER_H
#define DB_STREAMER_H

#include <QString>
#include <QSqlDatabase>
#include "entropy_engine.h"

class DbStreamer {
public:
    static DbStreamer& instance();
    bool connect_db(const QString& host, int port, const QString& dbName, const QString& user, const QString& password);
    void stream_telemetry(const EntropySample& sample, const QString& alertLevel, bool isAnomaly);

private:
    DbStreamer() = default;
    QSqlDatabase m_db;
    bool m_connected = false;
};

#endif // DB_STREAMER_H