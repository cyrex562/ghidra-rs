
bool sqlite3ResolveExprNames(long *param_1,long param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  bool bVar6;
  long *local_60;
  code *pcStack_58;
  code *local_50;
  undefined8 uStack_48;
  long *local_38;
  
  if (param_2 == 0) {
    return false;
  }
  local_60 = (long *)*param_1;
  uVar2 = *(uint *)(param_1 + 5);
  iVar3 = *(int *)(param_2 + 0x28);
  iVar4 = *(int *)((long)local_60 + 0x114);
  *(uint *)(param_1 + 5) = uVar2 & 0xf7ff6fef;
  iVar4 = iVar4 + iVar3;
  *(int *)((long)local_60 + 0x114) = iVar4;
  local_50 = resolveSelectStep;
  if ((uVar2 & 0x80000) != 0) {
    local_50 = (code *)0x0;
  }
  pcStack_58 = resolveExprStep;
  uStack_48 = 0;
  local_38 = param_1;
  if (*(int *)(*local_60 + 0x94) < iVar4) {
    sqlite3ErrorMsg(local_60,"Expression tree is too large (maximum depth %d)");
    bVar6 = true;
  }
  else {
    walkExpr(&local_60);
    iVar4 = *(int *)((long)param_1 + 0x24);
    uVar1 = *(uint *)(param_1 + 5);
    uVar5 = *(uint *)(param_2 + 4);
    *(int *)((long)local_60 + 0x114) = *(int *)((long)local_60 + 0x114) - *(int *)(param_2 + 0x28);
    *(uint *)(param_2 + 4) = uVar5 | uVar1 & 0x8010;
    *(uint *)(param_1 + 5) = uVar1 | uVar2 & 0x8009010;
    if (iVar4 < 1) {
      bVar6 = 0 < (int)local_60[6];
    }
    else {
      bVar6 = true;
    }
  }
  return bVar6;
}

