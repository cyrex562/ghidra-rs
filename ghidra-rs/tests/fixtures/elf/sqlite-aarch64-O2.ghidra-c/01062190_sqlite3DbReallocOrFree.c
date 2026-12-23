
undefined8 * sqlite3DbReallocOrFree(long param_1,undefined8 *param_2,ulong param_3)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  
  if (param_2 == (undefined8 *)0x0) {
    puVar2 = (undefined8 *)sqlite3DbMallocRawNN(param_1,param_3);
    return puVar2;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
      if ((*(undefined8 **)(param_1 + 0x1e0) <= param_2) &&
         (param_3 <= *(ushort *)(param_1 + 0x19e))) {
        return param_2;
      }
    }
    else if (param_3 < 0x81) {
      return param_2;
    }
  }
  puVar2 = (undefined8 *)dbReallocFinish();
  if (puVar2 != (undefined8 *)0x0) {
    return puVar2;
  }
  if (*(long *)(param_1 + 0x2f8) == 0) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= param_2) {
        uVar3 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
        *param_2 = uVar3;
        return (undefined8 *)0x0;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= param_2) {
        uVar3 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
        *param_2 = uVar3;
        return (undefined8 *)0x0;
      }
    }
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_2);
  }
  else {
    measureAllocationSize(param_1,param_2);
  }
  return (undefined8 *)0x0;
}

