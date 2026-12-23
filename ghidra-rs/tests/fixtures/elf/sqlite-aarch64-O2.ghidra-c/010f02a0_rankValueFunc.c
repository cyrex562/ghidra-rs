
void rankValueFunc(long *param_1)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    puVar1 = (undefined8 *)createAggContext(param_1,0x18);
  }
  else {
    puVar1 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar1 != (undefined8 *)0x0) {
    puVar2 = (undefined8 *)*param_1;
    if ((*(ushort *)(puVar2 + 1) & 0x2400) == 0) {
      *puVar2 = *puVar1;
      *(undefined2 *)(puVar2 + 1) = 4;
    }
    else {
      vdbeReleaseAndSetInt64();
    }
    *puVar1 = 0;
  }
  return;
}

