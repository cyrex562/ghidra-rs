
void FUN_140031ba0(longlong param_1,longlong param_2)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  int iVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  
  FUN_140031f10(*(int **)(param_2 + 0x18));
  *(undefined8 *)(param_2 + 0x18) = 0;
  if (*(char *)(param_2 + 0x5b) != '\0') {
    uVar6 = 0;
    do {
      puVar5 = *(undefined8 **)(param_2 + 0x78 + uVar6 * 0x68);
      if (puVar5 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_140031c90:
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(puVar5);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar5);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar5) goto LAB_140031c90;
          if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar5 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140031c90;
            *puVar5 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = puVar5;
          }
          else {
            *puVar5 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = puVar5;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar5);
        }
      }
      puVar5 = (undefined8 *)(uVar6 * 0x68 + param_2 + 0x60);
      lVar3 = puVar5[4];
      while (lVar3 != 0) {
        lVar2 = *(longlong *)(lVar3 + 8);
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(lVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar3);
        lVar3 = lVar2;
      }
      plVar1 = (longlong *)puVar5[9];
      if (plVar1 != (longlong *)0x0) {
        if (*plVar1 != 0) {
          (**(code **)(*plVar1 + 8))(plVar1);
          *plVar1 = 0;
        }
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(plVar1);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(plVar1);
      }
      plVar1 = (longlong *)puVar5[0xb];
      if (plVar1 != (longlong *)0x0) {
        if (*plVar1 != 0) {
          (**(code **)(*plVar1 + 8))(plVar1);
          *plVar1 = 0;
        }
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(plVar1);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(plVar1);
      }
      puVar5[2] = 0;
      puVar5[3] = 0;
      puVar5[10] = 0;
      puVar5[0xb] = 0;
      puVar5[8] = 0;
      puVar5[9] = 0;
      puVar5[6] = 0;
      puVar5[7] = 0;
      puVar5[4] = 0;
      puVar5[5] = 0;
      *puVar5 = 0;
      puVar5[1] = 0;
      puVar5[0xc] = 0;
      puVar5[2] = param_2;
      uVar6 = uVar6 + 1;
    } while (uVar6 < *(byte *)(param_2 + 0x5b));
  }
  if (*(longlong *)(param_2 + 0x40) == 0) {
    lVar3 = *(longlong *)(param_2 + 0x38);
    while (lVar3 != 0) {
      lVar2 = *(longlong *)(lVar3 + 8);
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(lVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar3);
      lVar3 = lVar2;
    }
  }
  *(undefined8 *)(param_2 + 0x38) = 0;
  *(undefined4 *)(param_2 + 0x48) = 0;
  *(undefined1 *)(param_2 + 0x58) = 0;
  *(undefined4 *)(param_2 + 0x50) = 0;
  *(undefined4 *)(param_2 + 8) = 0;
  puVar5 = *(undefined8 **)(param_2 + 0x30);
  if (puVar5 == (undefined8 *)0x0) goto LAB_140031ec1;
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar5);
      goto LAB_140031ec1;
    }
    if (puVar5 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar5) {
        *puVar5 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar5;
        goto LAB_140031ec1;
      }
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) {
        *puVar5 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar5;
        goto LAB_140031ec1;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(puVar5);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar5);
LAB_140031ec1:
  *(undefined8 *)(param_2 + 0x30) = 0;
  return;
}

