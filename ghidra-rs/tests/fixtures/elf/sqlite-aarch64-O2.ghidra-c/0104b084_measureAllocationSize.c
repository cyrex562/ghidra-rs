
void measureAllocationSize(long param_1,ulong param_2)

{
  uint uVar1;
  
  if (param_2 < *(ulong *)(param_1 + 0x1e8)) {
    if (*(ulong *)(param_1 + 0x1d8) <= param_2) {
      uVar1 = 0x80;
      goto LAB_0104b0d8;
    }
    if (*(ulong *)(param_1 + 0x1e0) <= param_2) {
      uVar1 = (uint)*(ushort *)(param_1 + 0x19e);
      goto LAB_0104b0d8;
    }
  }
  uVar1 = (*DAT_01118580)(param_2);
LAB_0104b0d8:
  **(int **)(param_1 + 0x2f8) = **(int **)(param_1 + 0x2f8) + uVar1;
  return;
}

