
void totalFinalize(undefined8 *param_1)

{
  ulong uVar1;
  ulong *puVar2;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar2 = (ulong *)createAggContext(param_1,0);
  }
  else {
    puVar2 = *(ulong **)(param_1[2] + 0x10);
  }
  if (puVar2 == (ulong *)0x0) {
    param_1 = (undefined8 *)*param_1;
    if ((*(byte *)((long)param_1 + 9) & 0x24) == 0) {
      *(undefined2 *)(param_1 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(param_1);
    }
    *(undefined2 *)(param_1 + 1) = 8;
    *param_1 = 0;
  }
  else {
    uVar1 = *puVar2;
    puVar2 = (ulong *)*param_1;
    if ((*(byte *)((long)puVar2 + 9) & 0x24) == 0) {
      *(undefined2 *)(puVar2 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar2);
    }
    if (((uVar1 & 0x7ff0000000000000) == 0x7ff0000000000000) && ((uVar1 & 0xfffffffffffff) != 0)) {
      return;
    }
    *puVar2 = uVar1;
    *(undefined2 *)(puVar2 + 1) = 8;
  }
  return;
}

