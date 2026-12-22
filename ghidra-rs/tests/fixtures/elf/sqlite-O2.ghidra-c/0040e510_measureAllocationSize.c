
void measureAllocationSize(long param_1,ulong param_2)

{
  uint uVar1;
  
  if ((param_1 != 0) && (param_2 < *(ulong *)(param_1 + 0x1e8))) {
    uVar1 = 0x80;
    if (*(ulong *)(param_1 + 0x1d8) <= param_2) goto LAB_0040e542;
    if (*(ulong *)(param_1 + 0x1e0) <= param_2) {
      uVar1 = (uint)*(ushort *)(param_1 + 0x19e);
      goto LAB_0040e542;
    }
  }
  uVar1 = (*DAT_004d9198)(param_2);
LAB_0040e542:
  **(int **)(param_1 + 0x2f8) = **(int **)(param_1 + 0x2f8) + uVar1;
  return;
}

