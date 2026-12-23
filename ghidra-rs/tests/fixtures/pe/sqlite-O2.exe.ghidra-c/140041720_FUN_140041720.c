
ulonglong FUN_140041720(byte *param_1)

{
  ushort uVar1;
  short sVar2;
  ulonglong uVar3;
  
  param_1[0x46] = 0;
  param_1[0x47] = 0;
  param_1[1] = param_1[1] & 0xf9;
  if (*param_1 != 0) {
    uVar3 = FUN_140047680(param_1);
    return uVar3;
  }
  sVar2 = *(short *)(param_1 + 0x56);
  uVar1 = sVar2 + 1;
  *(ushort *)(param_1 + 0x56) = uVar1;
  if (*(ushort *)(*(longlong *)(param_1 + 0x88) + 0x18) <= uVar1) {
    *(short *)(param_1 + 0x56) = sVar2;
    uVar3 = FUN_140047680(param_1);
    return uVar3;
  }
  if (*(char *)(*(longlong *)(param_1 + 0x88) + 8) == '\0') {
    uVar3 = FUN_140047a00((longlong)param_1);
    return uVar3;
  }
  return 0;
}

