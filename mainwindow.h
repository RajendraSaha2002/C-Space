#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTimer>
#include <QLabel>
#include <QPushButton>
#include <QProgressBar>

// Qt 6 Chart Includes
#include <QChartView>
#include <QChart>
#include <QLineSeries>
#include <QValueAxis>

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override = default;

private slots:
    void on_sample_tick();
    void on_toggle_monitor();
    void on_calibrate_baseline();
    void on_inject_anomaly();

private:
    void setup_ui();
    void setup_charts();
    void update_alert_panel(double entropy, double chi_sq);

    QTimer* m_sampleTimer;
    bool m_isRunning = false;
    bool m_anomalyInjected = false;
    int m_anomalyTicksRemaining = 0;

    // Baseline stats
    bool m_isCalibrating = false;
    int m_calibrationTicks = 0;
    std::vector<double> m_calibrationData;
    double m_baselineEntropyMean = 7.50;
    double m_baselineEntropyThreshold = 6.20;

    // Metrics UI
    QLabel* m_entropyValLabel;
    QLabel* m_chiSquareValLabel;
    QLabel* m_jitterValLabel;
    QLabel* m_alertBanner;
    QLabel* m_dbStatusLabel;
    QPushButton* m_toggleBtn;
    QPushButton* m_calibrateBtn;
    QPushButton* m_anomalyBtn;
    QProgressBar* m_calibProgress;

    // Charts UI
    QChartView* m_entropyChartView;
    QLineSeries* m_entropySeries;
    QLineSeries* m_thresholdSeries;
    QValueAxis* m_axisX_Entropy;
    QValueAxis* m_axisY_Entropy;

    QChartView* m_chiSquareChartView;
    QLineSeries* m_chiSquareSeries;
    QValueAxis* m_axisX_Chi;
    QValueAxis* m_axisY_Chi;

    int m_timeTick = 0;
    const int MAX_POINTS = 60;
};

#endif // MAINWINDOW_H