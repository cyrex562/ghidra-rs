
void row_numberValueFunc(long *param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar1 = (undefined8 *)createAggContext();
    uVar2 = 0;
    if (puVar1 != (undefined8 *)0x0) {
      uVar2 = *puVar1;
    }
    puVar1 = (undefined8 *)*param_1;
    if ((*(byte *)((long)puVar1 + 9) & 0x24) == 0) {
      *puVar1 = uVar2;
      *(undefined2 *)(puVar1 + 1) = 4;
      return;
    }
    vdbeReleaseAndSetInt64();
    return;
  }
  puVar1 = *(undefined8 **)(param_1[2] + 0x10);
  uVar2 = 0;
  if (puVar1 != (undefined8 *)0x0) {
    uVar2 = *puVar1;
  }
  puVar1 = (undefined8 *)*param_1;
  if ((*(byte *)((long)puVar1 + 9) & 0x24) == 0) {
    *puVar1 = uVar2;
    *(undefined2 *)(puVar1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

