
void FUN_1400aafa0(undefined8 *param_1)

{
  longlong lVar1;
  undefined8 *puVar2;
  ushort uVar3;
  int iVar4;
  undefined8 *puVar5;
  uint uVar6;
  
  lVar1 = **(longlong **)*param_1;
  puVar5 = (undefined8 *)param_1[4];
  if (0 < *(int *)((longlong)param_1 + 0x14)) {
    uVar6 = *(int *)((longlong)param_1 + 0x14) + 1;
    puVar5 = puVar5 + 4;
    do {
      uVar3 = *(ushort *)((longlong)puVar5 + -0xe);
      if (((uVar3 & 1) != 0) && ((char *)puVar5[-4] != (char *)0x0)) {
        FUN_14004fd70(lVar1,(char *)puVar5[-4]);
        uVar3 = *(ushort *)((longlong)puVar5 + -0xe);
      }
      if (((uVar3 & 0x10) != 0) || ((uVar3 & 0x20) != 0)) {
        puVar2 = (undefined8 *)*puVar5;
        FUN_1400aafa0(puVar2);
        if (puVar2 != (undefined8 *)0x0) {
          if (lVar1 == 0) {
LAB_1400ab070:
            if (DAT_14011ca28 != 0) {
              iVar4 = (*DAT_14011ca60)(puVar2);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar2);
          }
          else if (*(longlong *)(lVar1 + 0x300) == 0) {
            if (*(undefined8 **)(lVar1 + 0x1f0) <= puVar2) goto LAB_1400ab070;
            if (puVar2 < *(undefined8 **)(lVar1 + 0x1e0)) {
              if (puVar2 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_1400ab070;
              *puVar2 = *(undefined8 *)(lVar1 + 0x1c8);
              *(undefined8 **)(lVar1 + 0x1c8) = puVar2;
            }
            else {
              *puVar2 = *(undefined8 *)(lVar1 + 0x1d8);
              *(undefined8 **)(lVar1 + 0x1d8) = puVar2;
            }
          }
          else {
            FUN_14001cf80(lVar1,(ulonglong)puVar2);
          }
        }
      }
      uVar6 = uVar6 - 1;
      puVar5 = puVar5 + 7;
    } while (1 < uVar6);
    puVar5 = (undefined8 *)param_1[4];
  }
  if (puVar5 == param_1 + 5) {
    return;
  }
  if (puVar5 == (undefined8 *)0x0) {
    return;
  }
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)puVar5);
      return;
    }
    if (puVar5 < *(undefined8 **)(lVar1 + 0x1f0)) {
      if (puVar5 < *(undefined8 **)(lVar1 + 0x1e0)) {
        if (puVar5 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_1400ab128;
        *puVar5 = *(undefined8 *)(lVar1 + 0x1c8);
        *(undefined8 **)(lVar1 + 0x1c8) = puVar5;
      }
      else {
        *puVar5 = *(undefined8 *)(lVar1 + 0x1d8);
        *(undefined8 **)(lVar1 + 0x1d8) = puVar5;
      }
      return;
    }
  }
LAB_1400ab128:
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(puVar5);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400ab15a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(puVar5);
  return;
}

