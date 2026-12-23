
void sqlite3ExprAnalyzeAggList(undefined8 param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  long lVar3;
  undefined8 local_80;
  code *pcStack_78;
  code *local_70;
  code *pcStack_68;
  undefined4 local_60;
  undefined8 local_58;
  
  if (param_2 != (int *)0x0) {
    iVar1 = *param_2;
    if (0 < iVar1) {
      iVar2 = 0;
      lVar3 = 8;
      do {
        local_70 = sqlite3WalkerDepthIncrease;
        pcStack_68 = sqlite3WalkerDepthDecrease;
        local_60 = 0;
        local_80 = 0;
        pcStack_78 = analyzeAggregate;
        if (*(long *)((long)param_2 + lVar3) != 0) {
          local_58 = param_1;
          walkExpr(&local_80);
          iVar1 = *param_2;
        }
        iVar2 = iVar2 + 1;
        lVar3 = lVar3 + 0x18;
      } while (iVar2 < iVar1);
    }
  }
  return;
}

