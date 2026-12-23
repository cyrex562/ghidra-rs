
void row_numberValueFunc(long *param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    puVar1 = (undefined8 *)createAggContext(param_1,8);
  }
  else {
    puVar1 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar1 == (undefined8 *)0x0) {
    uVar2 = 0;
  }
  else {
    uVar2 = *puVar1;
  }
  puVar1 = (undefined8 *)*param_1;
  if ((*(ushort *)(puVar1 + 1) & 0x2400) == 0) {
    *puVar1 = uVar2;
    *(undefined2 *)(puVar1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

