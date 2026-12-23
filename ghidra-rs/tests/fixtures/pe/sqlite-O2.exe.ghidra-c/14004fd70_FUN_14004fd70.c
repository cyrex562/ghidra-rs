
void FUN_14004fd70(longlong param_1,char *param_2)

{
  undefined8 *puVar1;
  int *piVar2;
  uint uVar3;
  int iVar4;
  
  if ((*(ushort *)(param_2 + 5) & 0x8040) == 0) {
    if ((*(char **)(param_2 + 0x10) != (char *)0x0) && (*param_2 != -0x4f)) {
      FUN_14004fd70(param_1,*(char **)(param_2 + 0x10));
    }
    if (*(char **)(param_2 + 0x18) == (char *)0x0) {
      uVar3 = *(uint *)(param_2 + 4);
      piVar2 = *(int **)(param_2 + 0x20);
      if ((uVar3 & 0x800) == 0) {
        if (piVar2 != (int *)0x0) {
          FUN_140055d40(param_1,piVar2);
          uVar3 = *(uint *)(param_2 + 4);
        }
        if ((uVar3 & 0x1000000) != 0) {
          FUN_14004ff90(param_1,*(ulonglong **)(param_2 + 0x40));
        }
      }
      else if (piVar2 != (int *)0x0) {
        FUN_140050200(param_1,(undefined8 *)piVar2,1);
      }
    }
    else {
      FUN_14004fd70(param_1,*(char **)(param_2 + 0x18));
    }
  }
  if (((param_2[6] & 1U) != 0) &&
     (puVar1 = *(undefined8 **)(param_2 + 8), puVar1 != (undefined8 *)0x0)) {
    if (param_1 == 0) {
LAB_14004fe45:
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_14004fe45;
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_14004fe45;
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
  if ((param_2[7] & 8U) != 0) {
    return;
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(char **)(param_1 + 0x1f0)) {
      if (param_2 < *(char **)(param_1 + 0x1e0)) {
        if (param_2 < *(char **)(param_1 + 0x1e8)) goto LAB_14004feb8;
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(char **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(char **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_14004feb8:
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014004fee6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

