
void sqlite3ExprAnalyzeAggregates(undefined8 param_1,long param_2)

{
  undefined8 local_40;
  code *pcStack_38;
  code *local_30;
  code *pcStack_28;
  undefined4 local_20;
  undefined8 local_18;
  
  local_20 = 0;
  local_30 = sqlite3WalkerDepthIncrease;
  pcStack_28 = sqlite3WalkerDepthDecrease;
  local_40 = 0;
  pcStack_38 = analyzeAggregate;
  if (param_2 != 0) {
    local_18 = param_1;
    walkExpr(&local_40);
  }
  return;
}

