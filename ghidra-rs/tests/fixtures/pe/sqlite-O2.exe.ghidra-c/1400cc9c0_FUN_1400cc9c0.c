
void FUN_1400cc9c0(longlong param_1)

{
  int *piVar1;
  undefined8 *puVar2;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    puVar2 = (undefined8 *)FUN_14000e330(param_1,0x10);
  }
  else {
    puVar2 = *(undefined8 **)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  if (puVar2 != (undefined8 *)0x0) {
    piVar1 = (int *)(puVar2 + 1);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) {
      FUN_14000d600((longlong *)*puVar2);
      *puVar2 = 0;
    }
  }
  return;
}

