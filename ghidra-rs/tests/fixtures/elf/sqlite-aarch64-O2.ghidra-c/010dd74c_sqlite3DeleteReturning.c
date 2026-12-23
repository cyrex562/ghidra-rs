
void sqlite3DeleteReturning(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  sqlite3HashInsert(*(long *)(*(long *)(param_1 + 0x20) + 0x38) + 0x38,"sqlite_returning",0);
  if (param_2[1] != 0) {
    exprListDeleteNN(param_1);
  }
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,param_2);
    return;
  }
  if (*(undefined8 **)(param_1 + 0x1e8) <= param_2) {
LAB_010dd7cc:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x010dd81c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(param_2);
    return;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010dd7cc;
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

