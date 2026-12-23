
void recomputeColumnsUsed(undefined8 param_1,long param_2)

{
  undefined8 local_40;
  code *pcStack_38;
  code *pcStack_30;
  undefined8 uStack_28;
  undefined8 local_20;
  long lStack_18;
  
  if (*(long *)(param_2 + 0x20) != 0) {
    local_20 = 0;
    *(undefined8 *)(param_2 + 0x58) = 0;
    local_40 = 0;
    uStack_28 = 0;
    pcStack_38 = recomputeColumnsUsedExpr;
    pcStack_30 = sqlite3SelectWalkNoop;
    lStack_18 = param_2;
    sqlite3WalkSelect(&local_40,param_1);
  }
  return;
}

