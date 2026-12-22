
undefined8 * sqlite3DbMallocRawNN(long param_1,ulong param_2)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  
  if (*(ushort *)(param_1 + 0x19c) < param_2) {
    if (*(int *)(param_1 + 0x198) == 0) {
      *(int *)(param_1 + 0x1ac) = *(int *)(param_1 + 0x1ac) + 1;
      puVar2 = (undefined8 *)dbMallocRawFinish();
      return puVar2;
    }
    if (*(char *)(param_1 + 99) != '\0') {
      return (undefined8 *)0x0;
    }
  }
  else {
    if (param_2 < 0x81) {
      puVar2 = *(undefined8 **)(param_1 + 0x1d0);
      if (puVar2 != (undefined8 *)0x0) {
        uVar1 = *puVar2;
        *(int *)(param_1 + 0x1a8) = *(int *)(param_1 + 0x1a8) + 1;
        *(undefined8 *)(param_1 + 0x1d0) = uVar1;
        return puVar2;
      }
      puVar2 = *(undefined8 **)(param_1 + 0x1c8);
      if (puVar2 != (undefined8 *)0x0) {
        uVar1 = *puVar2;
        *(int *)(param_1 + 0x1a8) = *(int *)(param_1 + 0x1a8) + 1;
        *(undefined8 *)(param_1 + 0x1c8) = uVar1;
        return puVar2;
      }
    }
    puVar2 = *(undefined8 **)(param_1 + 0x1c0);
    if (puVar2 != (undefined8 *)0x0) {
      uVar1 = *puVar2;
      *(int *)(param_1 + 0x1a8) = *(int *)(param_1 + 0x1a8) + 1;
      *(undefined8 *)(param_1 + 0x1c0) = uVar1;
      return puVar2;
    }
    puVar2 = *(undefined8 **)(param_1 + 0x1b8);
    if (puVar2 != (undefined8 *)0x0) {
      uVar1 = *puVar2;
      *(int *)(param_1 + 0x1a8) = *(int *)(param_1 + 0x1a8) + 1;
      *(undefined8 *)(param_1 + 0x1b8) = uVar1;
      return puVar2;
    }
    *(int *)(param_1 + 0x1b0) = *(int *)(param_1 + 0x1b0) + 1;
  }
  puVar2 = (undefined8 *)dbMallocRawFinish();
  return puVar2;
}

