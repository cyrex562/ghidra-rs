
void FUN_1400557c0(longlong param_1,undefined8 *param_2)

{
  longlong lVar1;
  int iVar2;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  lVar1 = param_2[7];
  if (*(char **)(lVar1 + 0x28) != (char *)0x0) {
    FUN_14004fd70(param_1,*(char **)(lVar1 + 0x28));
  }
  if (*(int **)(lVar1 + 0x30) != (int *)0x0) {
    FUN_140055d40(param_1,*(int **)(lVar1 + 0x30));
  }
  if (*(undefined8 **)(lVar1 + 0x10) != (undefined8 *)0x0) {
    FUN_140050200(param_1,*(undefined8 **)(lVar1 + 0x10),1);
  }
  if ((char *)param_2[3] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[3]);
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055867;
        *param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_140055867:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140055895. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

