
ulonglong FUN_1400296d0(longlong param_1,short param_2,longlong param_3)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar1 = *(ushort *)(param_1 + 0x10);
  uVar2 = *(int *)(param_3 + 0x10) - (uint)uVar1;
  uVar3 = *(int *)(*(longlong *)(param_1 + 0x48) + 0x38) - 4;
  uVar4 = uVar2 % uVar3 + (uint)uVar1;
  if ((int)(uint)*(ushort *)(param_1 + 0xe) < (int)uVar4) {
    uVar4 = (uint)uVar1;
  }
  *(short *)(param_3 + 0x14) = (short)uVar4;
  *(short *)(param_3 + 0x16) = (((short)uVar4 + (short)*(undefined4 *)(param_3 + 8)) - param_2) + 4;
  return (ulonglong)uVar2 / (ulonglong)uVar3;
}

