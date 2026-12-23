
void fkTriggerDelete(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  lVar3 = param_2[7];
  if (*(long *)(lVar3 + 0x28) != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (*(long *)(lVar3 + 0x30) != 0) {
    exprListDeleteNN(param_1);
  }
  if (*(long *)(lVar3 + 0x10) != 0) {
    clearSelect(param_1,*(long *)(lVar3 + 0x10),1);
  }
  if (param_2[3] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083724;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
      }
      *param_2 = uVar2;
      return;
    }
  }
LAB_01083724:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x01083778. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

