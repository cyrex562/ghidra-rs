
void sqlite3VdbeDelete(long *param_1)

{
  long lVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  
  lVar4 = *param_1;
  sqlite3VdbeClearObject(lVar4,param_1);
  lVar3 = param_1[1];
  lVar1 = param_1[2];
  if (lVar3 == 0) {
    *(long *)(lVar4 + 8) = lVar1;
  }
  else {
    *(long *)(lVar3 + 0x10) = lVar1;
  }
  if (lVar1 != 0) {
    *(long *)(lVar1 + 8) = lVar3;
  }
  *param_1 = 0;
  *(undefined4 *)((long)param_1 + 0x24) = 0x5606c3c8;
  if (lVar4 != 0) {
    if (*(long *)(lVar4 + 0x2f8) != 0) {
      measureAllocationSize(lVar4,param_1);
      return;
    }
    if (param_1 < *(long **)(lVar4 + 0x1e8)) {
      if (param_1 < *(long **)(lVar4 + 0x1d8)) {
        if (param_1 < *(long **)(lVar4 + 0x1e0)) goto LAB_0105f270;
        lVar3 = *(long *)(lVar4 + 0x1c0);
        *(long **)(lVar4 + 0x1c0) = param_1;
      }
      else {
        lVar3 = *(long *)(lVar4 + 0x1d0);
        *(long **)(lVar4 + 0x1d0) = param_1;
      }
      *param_1 = lVar3;
      return;
    }
  }
LAB_0105f270:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0105f2c0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

