
ulonglong FUN_14003ffb0(longlong param_1,uint param_2,longlong *param_3)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = *(int *)(*(longlong *)(param_1 + 0x88) + 0x58) - (int)*(longlong *)(param_1 + 0x38);
  uVar3 = 0;
  if (0 < (int)uVar2) {
    uVar3 = uVar2;
  }
  if ((int)(uint)*(ushort *)(param_1 + 0x44) <= (int)uVar2) {
    uVar3 = (uint)*(ushort *)(param_1 + 0x44);
  }
  param_3[2] = *(longlong *)(param_1 + 0x38);
  if (uVar3 < param_2) {
    uVar1 = FUN_1400401d0(param_1,0,(ulonglong)param_2,param_3);
    return uVar1;
  }
  *(undefined2 *)(param_3 + 1) = 0x1010;
  *(uint *)((longlong)param_3 + 0xc) = param_2;
  return 0;
}

