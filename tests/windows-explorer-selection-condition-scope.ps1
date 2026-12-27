# Read-only parser + pure dynamic-scope regression. No Explorer, UIA, registry,
# CFAPI, process launch, or fixture root. Compatible with Windows PowerShell 5.1.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path $PSScriptRoot 'windows-explorer.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw 'Explorer test source parse failed' }
$wait = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Wait-Until'},$true))
$select = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Select-ExplorerFile'},$true))
if ($wait.Count -ne 1 -or $select.Count -ne 1) { throw 'Expected exact single source functions' }
$assign = @($select[0].Body.FindAll({
    param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $n.Left.VariablePath.UserPath -ieq 'selectedCondition'
},$true))
$findAll = @($select[0].Body.FindAll({
    param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
        $n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
        $n.Member.Value -ceq 'FindAll'
},$true))
if ($assign.Count -ne 1 -or $findAll.Count -ne 1 -or $findAll[0].Arguments.Count -ne 2 -or
    $findAll[0].Arguments[1] -isnot [System.Management.Automation.Language.VariableExpressionAst] -or
    $findAll[0].Arguments[1].VariablePath.UserPath -cne 'selectedCondition') {
    throw 'Selection must pass the separately named actual UIA condition to FindAll'
}
$bad = @($select[0].Body.FindAll({
    param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $n.VariablePath.UserPath -ieq 'condition'
},$true))
if ($bad.Count -ne 0) { throw 'Selection still references the dynamic Wait-Until condition name' }
# Define only the exact small polling helper, not the Explorer script.
# A pure object substitutes for the UIA PropertyCondition solely to demonstrate
# PowerShell dynamic variable scope. Both callbacks complete on first iteration.
. ([scriptblock]::Create($wait[0].Extent.Text))
function Invoke-OldScopeProbe {
    $condition = New-Object object
    $expected = $condition
    Wait-Until {
        [pscustomobject]@{Shadowed = ($condition -is [scriptblock]); Same = [object]::ReferenceEquals($condition,$expected)}
    } 'pure prior collision'
}
function Invoke-FixedScopeProbe {
    $selectedCondition = New-Object object
    $expected = $selectedCondition
    Wait-Until {
        [pscustomobject]@{Same = [object]::ReferenceEquals($selectedCondition,$expected); PollParameterStillScriptBlock = ($Condition -is [scriptblock])}
    } 'pure scoped selection'
}
$old = Invoke-OldScopeProbe
$fixed = Invoke-FixedScopeProbe
if (!$old.Shadowed -or $old.Same -or !$fixed.Same -or !$fixed.PollParameterStillScriptBlock) {
    throw 'PowerShell dynamic scope regression'
}
'PASS: exact selectedCondition source argument and pure Wait-Until dynamic scope regression; no actual Explorer/UIA invocation'
