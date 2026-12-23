
void sqlite3WithDelete(long param_1,int *param_2)

{
  int iVar1;
  undefined8 uVar2;
  int *piVar3;
  long lVar4;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  if (0 < *param_2) {
    lVar4 = 0;
    piVar3 = param_2 + 4;
    do {
      cteClear(param_1,piVar3);
      lVar4 = lVar4 + 1;
      piVar3 = piVar3 + 0xc;
    } while (lVar4 < *param_2);
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(int **)(param_1 + 0x1e8)) {
      if (param_2 < *(int **)(param_1 + 0x1d8)) {
        if (param_2 < *(int **)(param_1 + 0x1e0)) goto LAB_0107e610;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(int **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(int **)(param_1 + 0x1d0) = param_2;
      }
      *(undefined8 *)param_2 = uVar2;
      return;
    }
  }
LAB_0107e610:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0107e664. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

