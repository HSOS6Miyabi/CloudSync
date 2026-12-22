param([Parameter(Mandatory=$true)][string]$ModelPath)
# Verify that the shipped ONNX model loads through the Windows ML API
# (Windows.AI.MachineLearning.LearningModel.LoadFromFilePath).
# WinML is a separate API from the ONNX Runtime Python/native C API; this probe
# only checks model load + declares the model's input/output features.
$ErrorActionPreference = 'Stop'
try {
    [Windows.AI.MachineLearning.LearningModel, Windows.AI.MachineLearning, ContentType=WindowsRuntime] | Out-Null
    [Windows.AI.MachineLearning.LearningModelSession, Windows.AI.MachineLearning, ContentType=WindowsRuntime] | Out-Null
    $m = [Windows.AI.MachineLearning.LearningModel]::LoadFromFilePath($ModelPath)
    $in = @($m.InputFeatures | ForEach-Object { $_.Name + ':' + $_.Kind })
    $out = @($m.OutputFeatures | ForEach-Object { $_.Name + ':' + $_.Kind })
    [ordered]@{
        ok = $true
        api = 'Windows.AI.MachineLearning.LearningModel.LoadFromFilePath'
        model_path = $ModelPath
        model_name = $m.Name
        model_domain = $m.Domain
        model_version = $m.Version
        input_features = $in
        output_features = $out
        note = 'WinML LoadFromFilePath succeeded. WinML is a separate API, not an ONNX Runtime EP; --provider dml selects the DirectML EP in ORT.'
    } | ConvertTo-Json -Depth 4
} catch {
    [ordered]@{ ok = $false; error = $_.Exception.Message; model_path = $ModelPath } | ConvertTo-Json -Depth 4
    exit 1
}
