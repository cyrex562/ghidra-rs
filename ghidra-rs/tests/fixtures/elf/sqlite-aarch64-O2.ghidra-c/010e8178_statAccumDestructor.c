
void statAccumDestructor(long *param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  
  lVar2 = *param_1;
  if (lVar2 != 0) {
    if (*(long *)(lVar2 + 0x2f8) != 0) {
      measureAllocationSize(lVar2,param_1);
      return;
    }
    if (param_1 < *(long **)(lVar2 + 0x1e8)) {
      if (param_1 < *(long **)(lVar2 + 0x1d8)) {
        if (param_1 < *(long **)(lVar2 + 0x1e0)) goto LAB_010e81cc;
        lVar3 = *(long *)(lVar2 + 0x1c0);
        *(long **)(lVar2 + 0x1c0) = param_1;
      }
      else {
        lVar3 = *(long *)(lVar2 + 0x1d0);
        *(long **)(lVar2 + 0x1d0) = param_1;
      }
      *param_1 = lVar3;
      return;
    }
  }
LAB_010e81cc:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010e821c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

