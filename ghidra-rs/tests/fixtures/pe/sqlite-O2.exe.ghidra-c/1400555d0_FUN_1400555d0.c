
void FUN_1400555d0(longlong param_1,longlong param_2)

{
  undefined8 *puVar1;
  int iVar2;
  ulonglong *puVar3;
  int iVar4;
  
  puVar3 = *(ulonglong **)(param_2 + 8);
  if (puVar3 == (ulonglong *)0x0) {
    return;
  }
  if (0 < *(short *)(param_2 + 0x36)) {
    iVar4 = 0;
    do {
      puVar1 = (undefined8 *)*puVar3;
      if (puVar1 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_140055670:
          if (DAT_14011ca28 != 0) {
            iVar2 = (*DAT_14011ca60)(puVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar1);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_140055670;
          if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055670;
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
      iVar4 = iVar4 + 1;
      puVar3 = puVar3 + 3;
    } while (iVar4 < *(short *)(param_2 + 0x36));
    puVar3 = *(ulonglong **)(param_2 + 8);
    if (puVar3 == (ulonglong *)0x0) goto LAB_140055741;
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar3);
      goto LAB_140055741;
    }
    if (puVar3 < *(ulonglong **)(param_1 + 0x1f0)) {
      if (*(ulonglong **)(param_1 + 0x1e0) <= puVar3) {
        *puVar3 = *(ulonglong *)(param_1 + 0x1d8);
        *(ulonglong **)(param_1 + 0x1d8) = puVar3;
        goto LAB_140055741;
      }
      if (*(ulonglong **)(param_1 + 0x1e8) <= puVar3) {
        *puVar3 = *(ulonglong *)(param_1 + 0x1c8);
        *(ulonglong **)(param_1 + 0x1c8) = puVar3;
        goto LAB_140055741;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(puVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar3);
LAB_140055741:
  if ((*(char *)(param_2 + 0x3f) == '\0') && (*(int **)(param_2 + 0x50) != (int *)0x0)) {
    FUN_140055d40(param_1,*(int **)(param_2 + 0x50));
  }
  if ((param_1 == 0) || (*(longlong *)(param_1 + 0x300) == 0)) {
    *(undefined8 *)(param_2 + 8) = 0;
    *(undefined2 *)(param_2 + 0x36) = 0;
    if (*(char *)(param_2 + 0x3f) == '\0') {
      *(undefined8 *)(param_2 + 0x50) = 0;
    }
  }
  return;
}

