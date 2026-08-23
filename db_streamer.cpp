#include "db_streamer.h"
#include <QSqlQuery>
#include <QFile>
#include <QTextStream>

DbStreamer& DbStreamer::instance() {
    static DbStreamer inst;
    return inst;
}

bool DbStreamer::connect_db(const QString& host, int port, const QString& dbName, const QString& user, const QString& password) {
    m_db = QSqlDatabase::addDatabase("QPSQL", "HIDS_DB_CONN");
    m_db.setHostName(host);
    m_db.setPort(port);
    m_db.setDatabaseName(dbName);
    m_db.setUserName(user);
    m_db.setPassword(password);
    m_connected = m_db.open();
    return m_connected;
}

void DbStreamer::stream_telemetry(const EntropySample& s, const QString& alertLevel, bool isAnomaly) {
    if (m_connected && m_db.isOpen()) {
        QSqlQuery q(m_db);
        q.prepare("INSERT INTO entropy_telemetry_log (shannon_entropy, chi_square_stat, sample_size, "
                  "alert_level, mean_jitter_ns, is_anomaly) VALUES (:e, :c, :s, :a, :j, :anom)");
        q.bindValue(":e", s.shannon_entropy);
        q.bindValue(":c", s.chi_square);
        q.bindValue(":s", static_cast<int>(s.sample_size));
        q.bindValue(":a", alertLevel);
        q.bindValue(":j", s.mean_jitter_ns);
        q.bindValue(":anom", isAnomaly);
        q.exec();
    }

    // Offline streaming fallback
    QFile f("hids_offline_telemetry.sql");
    if (f.open(QIODevice::Append | QIODevice::Text)) {
        QTextStream out(&f);
        out << "INSERT INTO entropy_telemetry_log (shannon_entropy, chi_square_stat, sample_size, alert_level, mean_jitter_ns, is_anomaly) VALUES ("
            << s.shannon_entropy << ", " << s.chi_square << ", " << s.sample_size << ", '"
            << alertLevel << "', " << s.mean_jitter_ns << ", " << (isAnomaly ? "TRUE" : "FALSE") << ");\n";
    }
}