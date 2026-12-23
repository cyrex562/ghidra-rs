
undefined8 * FUN_140032fe0(longlong param_1,undefined8 *param_2,ulonglong param_3)

{
  int iVar1;
  undefined8 *puVar2;
  
  if (param_2 == (undefined8 *)0x0) {
    puVar2 = FUN_14001cfd0(param_1,param_3);
    return puVar2;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
      if ((*(undefined8 **)(param_1 + 0x1e8) <= param_2) &&
         (param_3 <= *(ushort *)(param_1 + 0x1a6))) {
        return param_2;
      }
    }
    else if (param_3 < 0x81) {
      return param_2;
    }
  }
  puVar2 = FUN_14001d080(param_1,param_2,param_3);
  if (puVar2 != (undefined8 *)0x0) {
    return puVar2;
  }
  if (*(longlong *)(param_1 + 0x300) != 0) {
    FUN_14001cf80(param_1,(ulonglong)param_2);
    return (undefined8 *)0x0;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
    if (*(undefined8 **)(param_1 + 0x1e0) <= param_2) {
      *param_2 = *(undefined8 *)(param_1 + 0x1d8);
      *(undefined8 **)(param_1 + 0x1d8) = param_2;
      return (undefined8 *)0x0;
    }
    if (*(undefined8 **)(param_1 + 0x1e8) <= param_2) {
      *param_2 = *(undefined8 *)(param_1 + 0x1c8);
      *(undefined8 **)(param_1 + 0x1c8) = param_2;
      return (undefined8 *)0x0;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)();
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(param_2);
  return (undefined8 *)0x0;
}

