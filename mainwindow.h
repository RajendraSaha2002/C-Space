#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTableWidget>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QTextEdit>
#include <QLabel>
#include <QDragEnterEvent>
#include <QDropEvent>

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override = default;

protected:
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;

private slots:
    void on_password_changed(const QString& text);
    void on_encrypt_clicked();
    void on_decrypt_clicked();
    void on_clear_clicked();

private:
    void setup_ui();
    void add_file_entry(const QString& path);
    int calculate_password_strength(const QString& pass);

    // --- Member Variables (Required for mainwindow.cpp) ---
    QTableWidget* m_fileTable;
    QLineEdit* m_passEdit;
    QProgressBar* m_strengthMeter;
    QLabel* m_strengthLabel;
    QProgressBar* m_progressBar;
    QPushButton* m_encryptBtn;
    QPushButton* m_decryptBtn;
    QPushButton* m_clearBtn;
    QTextEdit* m_logConsole;
};

#endif // MAINWINDOW_H