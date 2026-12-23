
void sqlite3RowSetDelete(undefined8 *param_1)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  
  sqlite3RowSetClear();
  lVar2 = param_1[1];
  if (lVar2 != 0) {
    if (*(long *)(lVar2 + 0x2f8) != 0) {
      measureAllocationSize(lVar2,param_1);
      return;
    }
    if (param_1 < *(undefined8 **)(lVar2 + 0x1e8)) {
      if (param_1 < *(undefined8 **)(lVar2 + 0x1d8)) {
        if (param_1 < *(undefined8 **)(lVar2 + 0x1e0)) goto LAB_0107f8fc;
        uVar3 = *(undefined8 *)(lVar2 + 0x1c0);
        *(undefined8 **)(lVar2 + 0x1c0) = param_1;
      }
      else {
        uVar3 = *(undefined8 *)(lVar2 + 0x1d0);
        *(undefined8 **)(lVar2 + 0x1d0) = param_1;
      }
      *param_1 = uVar3;
      return;
    }
  }
LAB_0107f8fc:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0107f94c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

