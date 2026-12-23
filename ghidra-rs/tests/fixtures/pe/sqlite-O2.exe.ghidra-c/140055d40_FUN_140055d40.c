
void FUN_140055d40(longlong param_1,int *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  
  piVar4 = param_2 + 2;
  iVar3 = *param_2 + 1;
  do {
    if (*(char **)piVar4 != (char *)0x0) {
      FUN_14004fd70(param_1,*(char **)piVar4);
    }
    puVar1 = *(undefined8 **)(piVar4 + 2);
    if (puVar1 != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_140055dd0:
        if (DAT_14011ca28 != 0) {
          iVar2 = (*DAT_14011ca60)(puVar1);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar1);
      }
      else if (*(longlong *)(param_1 + 0x300) == 0) {
        if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_140055dd0;
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
          if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055dd0;
          *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
          *(undefined8 **)(param_1 + 0x1c8) = puVar1;
        }
        else {
          *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
          *(undefined8 **)(param_1 + 0x1d8) = puVar1;
        }
      }
      else {
        FUN_14001cf80(param_1,(ulonglong)puVar1);
      }
    }
    piVar4 = piVar4 + 8;
    iVar3 = iVar3 + -1;
  } while (1 < iVar3);
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(int **)(param_1 + 0x1f0)) {
      if (param_2 < *(int **)(param_1 + 0x1e0)) {
        if (param_2 < *(int **)(param_1 + 0x1e8)) goto LAB_140055e6e;
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(int **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(int **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_140055e6e:
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140055ea0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

