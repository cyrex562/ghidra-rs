
undefined8 * FUN_14001d080(longlong param_1,undefined8 *param_2,ulonglong param_3)

{
  int iVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  
  if (*(char *)(param_1 + 99) == '\0') {
    if ((param_2 < *(undefined8 **)(param_1 + 0x1e8)) ||
       (*(undefined8 **)(param_1 + 0x1f0) <= param_2)) {
      puVar2 = (undefined8 *)FUN_140002de0((longlong)param_2,param_3);
      if (puVar2 != (undefined8 *)0x0) {
        return puVar2;
      }
      if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
        *(undefined1 *)(param_1 + 99) = 1;
        if (0 < *(int *)(param_1 + 0xe4)) {
          *(undefined4 *)(param_1 + 0x198) = 1;
        }
        *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
        *(undefined2 *)(param_1 + 0x1a4) = 0;
        if (*(longlong *)(param_1 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
        }
      }
    }
    else {
      puVar2 = FUN_14001cfd0(param_1,param_3);
      if (puVar2 != (undefined8 *)0x0) {
        uVar3 = 0x80;
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
          uVar3 = (ulonglong)*(ushort *)(param_1 + 0x1a6);
        }
        FUN_1400d2d90(puVar2,param_2,uVar3);
        if (*(longlong *)(param_1 + 0x300) != 0) {
          FUN_14001cf80(param_1,(ulonglong)param_2);
          return puVar2;
        }
        if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
          if (*(undefined8 **)(param_1 + 0x1e0) <= param_2) {
            *param_2 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = param_2;
            return puVar2;
          }
          if (*(undefined8 **)(param_1 + 0x1e8) <= param_2) {
            *param_2 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = param_2;
            return puVar2;
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar1 = (*DAT_14011ca60)();
          DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(param_2);
        return puVar2;
      }
    }
  }
  return (undefined8 *)0x0;
}

