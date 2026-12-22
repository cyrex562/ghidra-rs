
void rankValueFunc(long *param_1)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar2 = (undefined8 *)createAggContext(param_1,0x18);
  }
  else {
    puVar2 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar2 != (undefined8 *)0x0) {
    puVar1 = (undefined8 *)*param_1;
    if ((*(byte *)((long)puVar1 + 9) & 0x24) == 0) {
      *puVar1 = *puVar2;
      *(undefined2 *)(puVar1 + 1) = 4;
    }
    else {
      vdbeReleaseAndSetInt64();
    }
    *puVar2 = 0;
  }
  return;
}

