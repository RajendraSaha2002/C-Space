#include "mainwindow.h"
#include "ascon128.h"
#include "db_manager.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFileInfo>
#include <QMessageBox>
#include <QMimeData>
#include <QApplication>

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setup_ui();
    setAcceptDrops(true);
    setWindowTitle("ASCON-128 Cryptographic Desktop Vault");
    resize(860, 640);

    // Connect to PostgreSQL (Update with your credentials if required)
    DbManager::instance().connect_db("localhost", 5432, "vault_audit_db", "postgres", "postgres");
}

void MainWindow::setup_ui() {
    auto *central = new QWidget(this);
    auto *rootLayout = new QVBoxLayout(central);

    // Title Banner
    auto *titleLabel = new QLabel("🛡️ ASCON-128 Hardware-Lightweight Desktop Vault", this);
    titleLabel->setStyleSheet("font-size: 16px; font-weight: bold; padding: 6px; color: #2C3E50;");
    rootLayout->addWidget(titleLabel);

    // File Table
    m_fileTable = new QTableWidget(0, 4, this);
    m_fileTable->setHorizontalHeaderLabels({"Status", "File Name", "Size (Bytes)", "Full Path"});
    m_fileTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_fileTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    rootLayout->addWidget(m_fileTable);

    // Password & Strength Meter Layout
    auto *passLayout = new QHBoxLayout();
    passLayout->addWidget(new QLabel("Master Key:", this));
    m_passEdit = new QLineEdit(this);
    m_passEdit->setEchoMode(QLineEdit::Password);
    m_passEdit->setPlaceholderText("Enter vault password...");
    passLayout->addWidget(m_passEdit);

    m_strengthMeter = new QProgressBar(this);
    m_strengthMeter->setRange(0, 100);
    m_strengthMeter->setValue(0);
    m_strengthMeter->setTextVisible(false);
    m_strengthMeter->setFixedWidth(120);
    passLayout->addWidget(m_strengthMeter);

    m_strengthLabel = new QLabel("Strength: 0%", this);
    passLayout->addWidget(m_strengthLabel);
    rootLayout->addLayout(passLayout);

    // Action Buttons
    auto *btnLayout = new QHBoxLayout();
    m_encryptBtn = new QPushButton("🔒 Lock / Encrypt File(s)", this);
    m_decryptBtn = new QPushButton("🔓 Decrypt & Authenticate", this);
    m_clearBtn = new QPushButton("Clear List", this);
    m_encryptBtn->setStyleSheet("background-color: #27AE60; color: white; font-weight: bold; padding: 6px;");
    m_decryptBtn->setStyleSheet("background-color: #2980B9; color: white; font-weight: bold; padding: 6px;");

    btnLayout->addWidget(m_encryptBtn);
    btnLayout->addWidget(m_decryptBtn);
    btnLayout->addWidget(m_clearBtn);
    rootLayout->addLayout(btnLayout);

    // Progress Bar
    m_progressBar = new QProgressBar(this);
    m_progressBar->setRange(0, 100);
    m_progressBar->setValue(0);
    rootLayout->addWidget(m_progressBar);

    // Console Log
    m_logConsole = new QTextEdit(this);
    m_logConsole->setReadOnly(true);
    m_logConsole->setMaximumHeight(130);
    m_logConsole->setStyleSheet("background-color: #1E1E1E; color: #00FF66; font-family: monospace;");
    rootLayout->addWidget(m_logConsole);

    setCentralWidget(central);

    connect(m_passEdit, &QLineEdit::textChanged, this, &MainWindow::on_password_changed);
    connect(m_encryptBtn, &QPushButton::clicked, this, &MainWindow::on_encrypt_clicked);
    connect(m_decryptBtn, &QPushButton::clicked, this, &MainWindow::on_decrypt_clicked);
    connect(m_clearBtn, &QPushButton::clicked, this, &MainWindow::on_clear_clicked);
}

void MainWindow::dragEnterEvent(QDragEnterEvent *event) {
    if (event->mimeData()->hasUrls()) event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent *event) {
    for (const QUrl &url : event->mimeData()->urls()) {
        add_file_entry(url.toLocalFile());
    }
}

void MainWindow::add_file_entry(const QString& path) {
    QFileInfo info(path);
    if (!info.exists()) return;

    int row = m_fileTable->rowCount();
    m_fileTable->insertRow(row);

    QString status = path.endsWith(".ascon") ? "🔒 Encrypted" : "🔓 Plaintext";
    m_fileTable->setItem(row, 0, new QTableWidgetItem(status));
    m_fileTable->setItem(row, 1, new QTableWidgetItem(info.fileName()));
    m_fileTable->setItem(row, 2, new QTableWidgetItem(QString::number(info.size())));
    m_fileTable->setItem(row, 3, new QTableWidgetItem(path));
}

int MainWindow::calculate_password_strength(const QString& pass) {
    int score = 0;
    if (pass.length() >= 8) score += 30;
    if (pass.length() >= 14) score += 20;
    bool hasUpper = false, hasDigit = false, hasSpecial = false;
    for (QChar c : pass) {
        if (c.isUpper()) hasUpper = true;
        if (c.isDigit()) hasDigit = true;
        if (!c.isLetterOrNumber()) hasSpecial = true;
    }
    if (hasUpper) score += 15;
    if (hasDigit) score += 15;
    if (hasSpecial) score += 20;
    return std::min(score, 100);
}

void MainWindow::on_password_changed(const QString& text) {
    int strength = calculate_password_strength(text);
    m_strengthMeter->setValue(strength);
    m_strengthLabel->setText(QString("Strength: %1%").arg(strength));

    if (strength < 40) {
        m_strengthMeter->setStyleSheet("QProgressBar::chunk { background-color: #E74C3C; }");
    } else if (strength < 75) {
        m_strengthMeter->setStyleSheet("QProgressBar::chunk { background-color: #F39C12; }");
    } else {
        m_strengthMeter->setStyleSheet("QProgressBar::chunk { background-color: #27AE60; }");
    }
}

void MainWindow::on_encrypt_clicked() {
    QString pass = m_passEdit->text();
    if (pass.isEmpty()) {
        QMessageBox::warning(this, "Key Required", "Please enter a vault password first.");
        return;
    }
    auto key = Ascon128::derive_key_from_password(pass.toStdString());

    for (int r = 0; r < m_fileTable->rowCount(); ++r) {
        QString path = m_fileTable->item(r, 3)->text();
        if (path.endsWith(".ascon")) continue;

        QFile in(path);
        if (!in.open(QIODevice::ReadOnly)) continue;
        QByteArray data = in.readAll();
        in.close();

        std::vector<uint8_t> plain(data.begin(), data.end());
        auto nonce = Ascon128::generate_random_nonce();
        auto result = Ascon128::encrypt(plain, key, nonce);

        // Header: [16 bytes NONCE] + [16 bytes TAG] + [CIPHERTEXT]
        QString outPath = path + ".ascon";
        QFile out(outPath);
        if (out.open(QIODevice::WriteOnly)) {
            out.write(reinterpret_cast<const char*>(result.nonce.data()), 16);
            out.write(reinterpret_cast<const char*>(result.tag.data()), 16);
            out.write(reinterpret_cast<const char*>(result.ciphertext.data()), result.ciphertext.size());
            out.close();
        }

        QString hash = QString::fromStdString(Ascon128::sha256_file_hash(path.toStdString()));
        QString nonceHex = QString::fromStdString(Ascon128::to_hex(result.nonce.data(), 16));
        QString tagHex = QString::fromStdString(Ascon128::to_hex(result.tag.data(), 16));

        DbManager::instance().log_vault_action(hash, QFileInfo(path).fileName(), plain.size(),
                                              "ENCRYPT", nonceHex, tagHex, "AUTHENTICATED");

        m_fileTable->setItem(r, 0, new QTableWidgetItem("🔒 Encrypted"));
        m_logConsole->append(QString("[ENCRYPTED] %1 -> Tag: %2").arg(QFileInfo(path).fileName(), tagHex));
    }
    m_progressBar->setValue(100);
}

void MainWindow::on_decrypt_clicked() {
    QString pass = m_passEdit->text();
    if (pass.isEmpty()) {
        QMessageBox::warning(this, "Key Required", "Please enter a vault password first.");
        return;
    }
    auto key = Ascon128::derive_key_from_password(pass.toStdString());

    for (int r = 0; r < m_fileTable->rowCount(); ++r) {
        QString path = m_fileTable->item(r, 3)->text();
        if (!path.endsWith(".ascon")) continue;

        QFile in(path);
        if (!in.open(QIODevice::ReadOnly) || in.size() < 32) continue;

        std::array<uint8_t, 16> nonce{};
        std::array<uint8_t, 16> tag{};
        in.read(reinterpret_cast<char*>(nonce.data()), 16);
        in.read(reinterpret_cast<char*>(tag.data()), 16);
        QByteArray cipherBytes = in.readAll();
        in.close();

        std::vector<uint8_t> cipher(cipherBytes.begin(), cipherBytes.end());
        auto res = Ascon128::decrypt(cipher, key, nonce, tag);

        QString origPath = path.left(path.length() - 6);
        QString hash = QString::fromStdString(Ascon128::sha256_file_hash(path.toStdString()));
        QString nonceHex = QString::fromStdString(Ascon128::to_hex(nonce.data(), 16));
        QString tagHex = QString::fromStdString(Ascon128::to_hex(tag.data(), 16));

        if (res.success) {
            QFile out(origPath);
            if (out.open(QIODevice::WriteOnly)) {
                out.write(reinterpret_cast<const char*>(res.ciphertext.data()), res.ciphertext.size());
                out.close();
            }
            DbManager::instance().log_vault_action(hash, QFileInfo(path).fileName(), cipher.size(),
                                                  "DECRYPT", nonceHex, tagHex, "AUTHENTICATED");
            m_fileTable->setItem(r, 0, new QTableWidgetItem("🔓 Verified"));
            m_logConsole->append(QString("[DECRYPTED & AUTHENTICATED] %1").arg(QFileInfo(path).fileName()));
        } else {
            DbManager::instance().log_vault_action(hash, QFileInfo(path).fileName(), cipher.size(),
                                                  "DECRYPT", nonceHex, tagHex, "FAILED");
            m_fileTable->setItem(r, 0, new QTableWidgetItem("❌ Auth Fail"));
            m_logConsole->append(QString("[AUTH ERROR] Invalid Tag or Password for %1").arg(QFileInfo(path).fileName()));
        }
    }
    m_progressBar->setValue(100);
}

void MainWindow::on_clear_clicked() {
    m_fileTable->setRowCount(0);
    m_progressBar->setValue(0);
}