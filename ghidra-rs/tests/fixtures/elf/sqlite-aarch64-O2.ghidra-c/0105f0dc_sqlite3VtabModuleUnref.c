
void sqlite3VtabModuleUnref(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = *(int *)(param_2 + 2);
  *(int *)(param_2 + 2) = iVar1 + -1;
  if (iVar1 + -1 != 0) {
    return;
  }
  if ((code *)param_2[4] != (code *)0x0) {
    (*(code *)param_2[4])(param_2[3]);
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize();
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0105f164;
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
LAB_0105f164:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0105f1bc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

