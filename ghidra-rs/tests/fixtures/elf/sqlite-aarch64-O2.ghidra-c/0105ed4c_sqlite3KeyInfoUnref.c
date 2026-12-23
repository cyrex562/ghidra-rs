
void sqlite3KeyInfoUnref(int *param_1)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  
  if ((param_1 == (int *)0x0) || (iVar1 = *param_1, *param_1 = iVar1 + -1, iVar1 + -1 != 0)) {
    return;
  }
  lVar2 = *(long *)(param_1 + 4);
  if (lVar2 != 0) {
    if (*(long *)(lVar2 + 0x2f8) != 0) {
      measureAllocationSize(lVar2,param_1);
      return;
    }
    if (param_1 < *(int **)(lVar2 + 0x1e8)) {
      if (*(int **)(lVar2 + 0x1d8) <= param_1) {
        uVar3 = *(undefined8 *)(lVar2 + 0x1d0);
        *(int **)(lVar2 + 0x1d0) = param_1;
        *(undefined8 *)param_1 = uVar3;
        return;
      }
      if (*(int **)(lVar2 + 0x1e0) <= param_1) {
        uVar3 = *(undefined8 *)(lVar2 + 0x1c0);
        *(int **)(lVar2 + 0x1c0) = param_1;
        *(undefined8 *)param_1 = uVar3;
        return;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)();
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0105ee04. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

