#include "mainwindow.h"
#include "entropy_engine.h"
#include "db_streamer.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QMessageBox>

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    setup_ui();
    setup_charts();

    m_sampleTimer = new QTimer(this);
    connect(m_sampleTimer, &QTimer::timeout, this, &MainWindow::on_sample_tick);

    // Initialize PostgreSQL Connection
    bool connected = DbStreamer::instance().connect_db("localhost", 5432, "postgres", "postgres", "postgres");
    m_dbStatusLabel->setText(connected ? "PostgreSQL: Connected (Live Stream)" : "PostgreSQL: Offline (Local SQL Logging)");
    m_dbStatusLabel->setStyleSheet(connected ? "color: #27AE60; font-weight: bold;" : "color: #E67E22; font-weight: bold;");

    setWindowTitle("HIDS Real-Time Entropy & Jitter Monitor");
    resize(1100, 800);
}

void MainWindow::setup_ui() {
    auto *central = new QWidget(this);
    auto *mainLayout = new QVBoxLayout(central);

    // 1. Top Alert Banner
    m_alertBanner = new QLabel("STATUS: NOMINAL (SYSTEM CALIBRATED)", this);
    m_alertBanner->setAlignment(Qt::AlignCenter);
    m_alertBanner->setFixedHeight(45);
    m_alertBanner->setStyleSheet("background-color: #27AE60; color: white; font-size: 16px; font-weight: bold; border-radius: 4px;");
    mainLayout->addWidget(m_alertBanner);

    // 2. Telemetry Cards
    auto *cardsLayout = new QHBoxLayout();
    auto createCard = [this](const QString& title, QLabel*& valLabel) {
        auto *box = new QGroupBox(title, this);
        auto *l = new QVBoxLayout(box);
        valLabel = new QLabel("0.00", box);
        valLabel->setAlignment(Qt::AlignCenter);
        valLabel->setStyleSheet("font-size: 22px; font-weight: bold; color: #2C3E50;");
        l->addWidget(valLabel);
        return box;
    };

    cardsLayout->addWidget(createCard("Shannon Entropy (bits/byte)", m_entropyValLabel));
    cardsLayout->addWidget(createCard("Chi-Square (χ²) Statistic", m_chiSquareValLabel));
    cardsLayout->addWidget(createCard("Timer Jitter (ns)", m_jitterValLabel));
    mainLayout->addLayout(cardsLayout);

    // 3. Control Panel Layout
    auto *controlsLayout = new QHBoxLayout();
    m_toggleBtn = new QPushButton("▶ Start HIDS Monitor", this);
    m_calibrateBtn = new QPushButton("⚙ Run Baseline Calibration", this);
    m_anomalyBtn = new QPushButton("⚡ Inject Entropy Anomaly", this);
    m_toggleBtn->setStyleSheet("background-color: #2980B9; color: white; font-weight: bold; padding: 6px 14px;");
    m_calibrateBtn->setStyleSheet("background-color: #8E44AD; color: white; font-weight: bold; padding: 6px 14px;");
    m_anomalyBtn->setStyleSheet("background-color: #C0392B; color: white; font-weight: bold; padding: 6px 14px;");

    m_calibProgress = new QProgressBar(this);
    m_calibProgress->setRange(0, 30);
    m_calibProgress->setValue(0);
    m_calibProgress->setVisible(false);

    controlsLayout->addWidget(m_toggleBtn);
    controlsLayout->addWidget(m_calibrateBtn);
    controlsLayout->addWidget(m_anomalyBtn);
    controlsLayout->addWidget(m_calibProgress);
    mainLayout->addLayout(controlsLayout);

    // 4. Charts Area
    m_entropyChartView = new QChartView(this);
    m_chiSquareChartView = new QChartView(this);
    m_entropyChartView->setRenderHint(QPainter::Antialiasing);
    m_chiSquareChartView->setRenderHint(QPainter::Antialiasing);

    mainLayout->addWidget(m_entropyChartView, 1);
    mainLayout->addWidget(m_chiSquareChartView, 1);

    // 5. Bottom Status Bar
    m_dbStatusLabel = new QLabel("PostgreSQL: Initializing...", this);
    mainLayout->addWidget(m_dbStatusLabel);

    setCentralWidget(central);

    connect(m_toggleBtn, &QPushButton::clicked, this, &MainWindow::on_toggle_monitor);
    connect(m_calibrateBtn, &QPushButton::clicked, this, &MainWindow::on_calibrate_baseline);
    connect(m_anomalyBtn, &QPushButton::clicked, this, &MainWindow::on_inject_anomaly);
}

void MainWindow::setup_charts() {
    // Entropy Chart
    auto *entropyChart = new QChart();
    entropyChart->setTitle("Real-Time Shannon Entropy Stream (H)");
    m_entropySeries = new QLineSeries();
    m_entropySeries->setName("Timer-Jitter Entropy");
    m_thresholdSeries = new QLineSeries();
    m_thresholdSeries->setName("Anomaly Threshold");

    QPen threshPen(Qt::red);
    threshPen.setStyle(Qt::DashLine);
    threshPen.setWidth(2);
    m_thresholdSeries->setPen(threshPen);

    entropyChart->addSeries(m_entropySeries);
    entropyChart->addSeries(m_thresholdSeries);

    m_axisX_Entropy = new QValueAxis();
    m_axisY_Entropy = new QValueAxis();
    m_axisX_Entropy->setRange(0, MAX_POINTS);
    m_axisX_Entropy->setTitleText("Time Samples");
    m_axisY_Entropy->setRange(0.0, 8.5);
    m_axisY_Entropy->setTitleText("Bits per Byte");

    entropyChart->addAxis(m_axisX_Entropy, Qt::AlignBottom);
    entropyChart->addAxis(m_axisY_Entropy, Qt::AlignLeft);
    m_entropySeries->attachAxis(m_axisX_Entropy);
    m_entropySeries->attachAxis(m_axisY_Entropy);
    m_thresholdSeries->attachAxis(m_axisX_Entropy);
    m_thresholdSeries->attachAxis(m_axisY_Entropy);
    m_entropyChartView->setChart(entropyChart);

    // Chi-Square Chart
    auto *chiChart = new QChart();
    chiChart->setTitle("Chi-Square (χ²) Uniformity Metric");
    m_chiSquareSeries = new QLineSeries();
    m_chiSquareSeries->setName("χ² Stat");
    QPen chiPen(QColor(230, 126, 34));
    chiPen.setWidth(2);
    m_chiSquareSeries->setPen(chiPen);

    chiChart->addSeries(m_chiSquareSeries);
    m_axisX_Chi = new QValueAxis();
    m_axisY_Chi = new QValueAxis();
    m_axisX_Chi->setRange(0, MAX_POINTS);
    m_axisX_Chi->setTitleText("Time Samples");
    m_axisY_Chi->setRange(0.0, 1500.0);
    m_axisY_Chi->setTitleText("χ² Value");

    chiChart->addAxis(m_axisX_Chi, Qt::AlignBottom);
    chiChart->addAxis(m_axisY_Chi, Qt::AlignLeft);
    m_chiSquareSeries->attachAxis(m_axisX_Chi);
    m_chiSquareSeries->attachAxis(m_axisY_Chi);
    m_chiSquareChartView->setChart(chiChart);
}

void MainWindow::on_toggle_monitor() {
    if (!m_isRunning) {
        m_sampleTimer->start(200); // 5 Hz telemetry sampling rate
        m_toggleBtn->setText("⏹ Stop HIDS Monitor");
        m_toggleBtn->setStyleSheet("background-color: #7F8C8D; color: white; font-weight: bold;");
        m_isRunning = true;
    } else {
        m_sampleTimer->stop();
        m_toggleBtn->setText("▶ Start HIDS Monitor");
        m_toggleBtn->setStyleSheet("background-color: #2980B9; color: white; font-weight: bold;");
        m_isRunning = false;
    }
}

void MainWindow::on_calibrate_baseline() {
    m_isCalibrating = true;
    m_calibrationTicks = 0;
    m_calibrationData.clear();
    m_calibProgress->setVisible(true);
    m_calibProgress->setValue(0);
    if (!m_isRunning) on_toggle_monitor();
}

void MainWindow::on_inject_anomaly() {
    m_anomalyInjected = true;
    m_anomalyTicksRemaining = 25; // 5-second simulated attack
}

void MainWindow::on_sample_tick() {
    std::vector<uint8_t> raw_samples;
    if (m_anomalyInjected && m_anomalyTicksRemaining > 0) {
        // Simulate low-entropy structured payload / hook tampering
        raw_samples.resize(512);
        for (size_t i = 0; i < 512; ++i) raw_samples[i] = static_cast<uint8_t>(i % 8);
        m_anomalyTicksRemaining--;
        if (m_anomalyTicksRemaining == 0) m_anomalyInjected = false;
    } else {
        raw_samples = EntropyEngine::collect_timer_jitter(512);
    }

    EntropySample sample = EntropyEngine::evaluate_stream(raw_samples);

    // Calibration Routine
    if (m_isCalibrating) {
        m_calibrationData.push_back(sample.shannon_entropy);
        m_calibProgress->setValue(++m_calibrationTicks);
        if (m_calibrationTicks >= 30) {
            m_isCalibrating = false;
            m_calibProgress->setVisible(false);
            double sum = std::accumulate(m_calibrationData.begin(), m_calibrationData.end(), 0.0);
            m_baselineEntropyMean = sum / m_calibrationData.size();
            m_baselineEntropyThreshold = m_baselineEntropyMean - 1.20;
            QMessageBox::information(this, "Calibration Complete",
                                     QString("Baseline Calibrated!\nMean Entropy: %1 bits\nThreshold: %2 bits")
                                     .arg(m_baselineEntropyMean, 0, 'f', 2)
                                     .arg(m_baselineEntropyThreshold, 0, 'f', 2));
        }
    }

    // Update Numerical Cards
    m_entropyValLabel->setText(QString::number(sample.shannon_entropy, 'f', 4));
    m_chiSquareValLabel->setText(QString::number(sample.chi_square, 'f', 2));
    m_jitterValLabel->setText(QString::number(sample.mean_jitter_ns, 'f', 2));

    // Update Alert Banner and Status
    update_alert_panel(sample.shannon_entropy, sample.chi_square);

    bool isAnomaly = (sample.shannon_entropy < m_baselineEntropyThreshold) || (sample.chi_square > 800.0);
    QString alertLevel = isAnomaly ? (sample.shannon_entropy < 4.0 ? "CRITICAL" : "WARNING") : "NORMAL";

    // Stream Telemetry to PostgreSQL
    DbStreamer::instance().stream_telemetry(sample, alertLevel, isAnomaly);

    // Scroll Charts
    m_timeTick++;
    m_entropySeries->append(m_timeTick, sample.shannon_entropy);
    m_thresholdSeries->append(m_timeTick, m_baselineEntropyThreshold);
    m_chiSquareSeries->append(m_timeTick, sample.chi_square);

    if (m_entropySeries->count() > MAX_POINTS) {
        m_entropySeries->remove(0);
        m_thresholdSeries->remove(0);
        m_chiSquareSeries->remove(0);
        m_axisX_Entropy->setRange(m_timeTick - MAX_POINTS, m_timeTick);
        m_axisX_Chi->setRange(m_timeTick - MAX_POINTS, m_timeTick);
    }
}

void MainWindow::update_alert_panel(double entropy, double chi_sq) {
    if (entropy < m_baselineEntropyThreshold || chi_sq > 800.0) {
        m_alertBanner->setText(QString("🚨 CRITICAL ANOMALY DETECTED: ENTROPY DROP (%1) / CHI-SQ SPIKE (%2)")
                               .arg(entropy, 0, 'f', 2).arg(chi_sq, 0, 'f', 1));
        m_alertBanner->setStyleSheet("background-color: #C0392B; color: white; font-size: 16px; font-weight: bold; border-radius: 4px;");
    } else if (entropy < (m_baselineEntropyThreshold + 0.5)) {
        m_alertBanner->setText("⚠️ WARNING: ELEVATED JITTER VARIANCE DETECTED");
        m_alertBanner->setStyleSheet("background-color: #F39C12; color: white; font-size: 16px; font-weight: bold; border-radius: 4px;");
    } else {
        m_alertBanner->setText("🛡️ STATUS: NOMINAL (HARDWARE ENTROPY HEALTHY)");
        m_alertBanner->setStyleSheet("background-color: #27AE60; color: white; font-size: 16px; font-weight: bold; border-radius: 4px;");
    }
}