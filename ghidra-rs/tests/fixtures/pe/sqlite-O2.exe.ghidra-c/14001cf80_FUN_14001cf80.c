
void FUN_14001cf80(longlong param_1,ulonglong param_2)

{
  uint uVar1;
  
  if (param_2 < *(ulonglong *)(param_1 + 0x1f0)) {
    uVar1 = 0x80;
    if (*(ulonglong *)(param_1 + 0x1e0) <= param_2) goto LAB_14001cfb7;
    if (*(ulonglong *)(param_1 + 0x1e8) <= param_2) {
      uVar1 = (uint)*(ushort *)(param_1 + 0x1a6);
      goto LAB_14001cfb7;
    }
  }
  uVar1 = (*DAT_14011ca60)(param_2);
LAB_14001cfb7:
  **(int **)(param_1 + 0x300) = **(int **)(param_1 + 0x300) + uVar1;
  return;
}

