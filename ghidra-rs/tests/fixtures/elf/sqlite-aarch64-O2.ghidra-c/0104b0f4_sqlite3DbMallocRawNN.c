
undefined8 * sqlite3DbMallocRawNN(long param_1,ulong param_2)

{
  undefined8 *puVar1;
  int iVar2;
  
  if (*(ushort *)(param_1 + 0x19c) < param_2) {
    if (*(int *)(param_1 + 0x198) == 0) {
      *(int *)(param_1 + 0x1ac) = *(int *)(param_1 + 0x1ac) + 1;
    }
    else if (*(char *)(param_1 + 99) != '\0') {
      return (undefined8 *)0x0;
    }
    puVar1 = (undefined8 *)dbMallocRawFinish();
    return puVar1;
  }
  if (param_2 < 0x81) {
    puVar1 = *(undefined8 **)(param_1 + 0x1d0);
    if (puVar1 != (undefined8 *)0x0) {
      iVar2 = *(int *)(param_1 + 0x1a8);
      *(undefined8 *)(param_1 + 0x1d0) = *puVar1;
      goto LAB_0104b18c;
    }
    puVar1 = *(undefined8 **)(param_1 + 0x1c8);
    if (puVar1 != (undefined8 *)0x0) {
      iVar2 = *(int *)(param_1 + 0x1a8);
      *(undefined8 *)(param_1 + 0x1c8) = *puVar1;
      goto LAB_0104b18c;
    }
  }
  puVar1 = *(undefined8 **)(param_1 + 0x1c0);
  if (puVar1 == (undefined8 *)0x0) {
    puVar1 = *(undefined8 **)(param_1 + 0x1b8);
    if (puVar1 == (undefined8 *)0x0) {
      *(int *)(param_1 + 0x1b0) = *(int *)(param_1 + 0x1b0) + 1;
      puVar1 = (undefined8 *)dbMallocRawFinish();
      return puVar1;
    }
    iVar2 = *(int *)(param_1 + 0x1a8);
    *(undefined8 *)(param_1 + 0x1b8) = *puVar1;
  }
  else {
    iVar2 = *(int *)(param_1 + 0x1a8);
    *(undefined8 *)(param_1 + 0x1c0) = *puVar1;
  }
LAB_0104b18c:
  *(int *)(param_1 + 0x1a8) = iVar2 + 1;
  return puVar1;
}

