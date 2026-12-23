
void FUN_140054ab0(longlong *param_1,longlong param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  undefined8 *puVar4;
  
  lVar2 = *param_1;
  iVar3 = *(int *)(param_2 + 0x40);
  if (*(int *)(lVar2 + 0x90) <= iVar3 + 3) {
    FUN_1400117e0(param_1);
  }
  uVar1 = (longlong)iVar3 * 8 + 0x10;
  puVar4 = *(undefined8 **)(param_2 + 0x48);
  if (puVar4 == (undefined8 *)0x0) {
    puVar4 = FUN_14001cfd0(lVar2,uVar1);
    if (puVar4 != (undefined8 *)0x0) goto LAB_140054b4c;
LAB_140054b73:
    if (param_3 != (undefined8 *)0x0) {
      if (*(longlong *)(lVar2 + 0x300) != 0) {
        FUN_14001cf80(lVar2,(ulonglong)param_3);
        return;
      }
      if (*(undefined8 **)(lVar2 + 0x1f0) <= param_3) {
LAB_140054bb2:
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(param_3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
                    /* WARNING: Could not recover jumptable at 0x000140054be2. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_14011ca50)(param_3);
        return;
      }
      if (param_3 < *(undefined8 **)(lVar2 + 0x1e0)) {
        if (param_3 < *(undefined8 **)(lVar2 + 0x1e8)) goto LAB_140054bb2;
        *param_3 = *(undefined8 *)(lVar2 + 0x1c8);
        *(undefined8 **)(lVar2 + 0x1c8) = param_3;
      }
      else {
        *param_3 = *(undefined8 *)(lVar2 + 0x1d8);
        *(undefined8 **)(lVar2 + 0x1d8) = param_3;
      }
    }
  }
  else {
    if (puVar4 < *(undefined8 **)(lVar2 + 0x1f0)) {
      if (puVar4 < *(undefined8 **)(lVar2 + 0x1e0)) {
        if ((puVar4 < *(undefined8 **)(lVar2 + 0x1e8)) || (*(ushort *)(lVar2 + 0x1a6) < uVar1))
        goto LAB_140054b3c;
      }
      else if (0x80 < uVar1) goto LAB_140054b3c;
    }
    else {
LAB_140054b3c:
      puVar4 = FUN_14001d080(lVar2,puVar4,uVar1);
      if (puVar4 == (undefined8 *)0x0) goto LAB_140054b73;
    }
LAB_140054b4c:
    iVar3 = *(int *)(param_2 + 0x40);
    *(int *)(param_2 + 0x40) = iVar3 + 1;
    puVar4[iVar3] = param_3;
    puVar4[(longlong)iVar3 + 1] = 0;
    *(undefined8 **)(param_2 + 0x48) = puVar4;
  }
  return;
}

