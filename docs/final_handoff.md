# GhostScan demo guide

Start the [archived viewer](../README.md#open-the-demo). The four entries in **Capture list** are stored results from Round 3. No network traffic is generated.

1. Select **Alert only** under **Show**. Both scan recordings appear. Select a row to inspect the recorded decision, first-alert time and number of flagged blocks.
2. Switch to **Benign-labeled**. Neither benign recording raised an alert. Across these two files, 0 of 35 complete blocks were flagged.
3. Open **Model validation**. The recall and F1 scores come from a separate source-disjoint evaluation. ROC-AUC measures ranking across thresholds.
4. Choose **Restore archive** to return to all four recordings. **Save report** exports the evaluation as JSON.

For new offline scoring, follow the [engine setup](../gui/README.md). **Run offline evaluation** stays disabled in archived mode. The private training data and capture archive are unnecessary for reviewing the recorded results.

The [final report](GhostScan_Stage3_Final_Report.docx) and [extended analysis](GhostScan_Final_Report.md) explain the difference between capture-level decisions and block-level metrics.
