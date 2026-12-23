
void FUN_1400a7260(longlong param_1,longlong param_2)

{
  uint uVar1;
  longlong lVar2;
  undefined8 *puVar3;
  int iVar4;
  undefined8 *puVar5;
  
  uVar1 = *(uint *)(param_2 + 0x28);
  if ((uVar1 & 0x4400) == 0) {
    return;
  }
  if (((uVar1 & 0x400) != 0) && (*(char *)(param_2 + 0x1c) != '\0')) {
    lVar2 = *(longlong *)(param_2 + 0x20);
    if (lVar2 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(lVar2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar2);
    }
    *(undefined1 *)(param_2 + 0x1c) = 0;
    goto LAB_1400a73e7;
  }
  if ((uVar1 & 0x4000) == 0) {
    return;
  }
  puVar5 = *(undefined8 **)(param_2 + 0x20);
  if (puVar5 == (undefined8 *)0x0) {
    return;
  }
  puVar3 = (undefined8 *)puVar5[4];
  if (puVar3 == (undefined8 *)0x0) {
LAB_1400a7379:
    if (param_1 != 0) goto LAB_1400a737e;
  }
  else {
    if (param_1 == 0) {
LAB_1400a733d:
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
      puVar5 = *(undefined8 **)(param_2 + 0x20);
      goto LAB_1400a7379;
    }
    if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar3) goto LAB_1400a733d;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400a733d;
        *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar3;
        puVar5 = *(undefined8 **)(param_2 + 0x20);
      }
      else {
        *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar3;
        puVar5 = *(undefined8 **)(param_2 + 0x20);
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar3);
      puVar5 = *(undefined8 **)(param_2 + 0x20);
    }
LAB_1400a737e:
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar5);
      goto LAB_1400a73e7;
    }
    if (puVar5 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar5) {
        *puVar5 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar5;
        goto LAB_1400a73e7;
      }
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) {
        *puVar5 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar5;
        goto LAB_1400a73e7;
      }
    }
  }
  if (puVar5 != (undefined8 *)0x0) {
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(puVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar5);
  }
LAB_1400a73e7:
  *(undefined8 *)(param_2 + 0x20) = 0;
  return;
}

