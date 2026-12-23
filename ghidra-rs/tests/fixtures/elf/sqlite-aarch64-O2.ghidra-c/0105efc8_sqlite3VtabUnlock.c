
void sqlite3VtabUnlock(long *param_1)

{
  long *plVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  
  lVar4 = *param_1;
  iVar2 = (int)param_1[3] + -1;
  *(int *)(param_1 + 3) = iVar2;
  if (iVar2 != 0) {
    return;
  }
  plVar1 = (long *)param_1[2];
  sqlite3VtabModuleUnref(lVar4,param_1[1]);
  if (plVar1 != (long *)0x0) {
    (**(code **)(*plVar1 + 0x20))(plVar1);
  }
  if (lVar4 != 0) {
    if (*(long *)(lVar4 + 0x2f8) != 0) {
      measureAllocationSize(lVar4,param_1);
      return;
    }
    if (param_1 < *(long **)(lVar4 + 0x1e8)) {
      if (param_1 < *(long **)(lVar4 + 0x1d8)) {
        if (param_1 < *(long **)(lVar4 + 0x1e0)) goto LAB_0105f068;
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
LAB_0105f068:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0105f0bc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

