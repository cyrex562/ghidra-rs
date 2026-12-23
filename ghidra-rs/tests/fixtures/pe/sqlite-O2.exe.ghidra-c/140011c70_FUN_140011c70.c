
void FUN_140011c70(longlong *param_1,int param_2)

{
  uint uVar1;
  
  uVar1 = 1 << ((byte)param_2 & 0x1f);
  *(uint *)((longlong)param_1 + 0xd4) = *(uint *)((longlong)param_1 + 0xd4) | uVar1;
  if ((param_2 != 1) &&
     (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + (longlong)param_2 * 0x20) + 0x11)
      != '\0')) {
    *(uint *)(param_1 + 0x1b) = *(uint *)(param_1 + 0x1b) | uVar1;
  }
  return;
}

