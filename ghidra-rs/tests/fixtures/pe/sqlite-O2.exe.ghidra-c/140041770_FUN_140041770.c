
ulonglong FUN_140041770(byte *param_1)

{
  ulonglong uVar1;
  
  param_1[1] = param_1[1] & 0xf1;
  param_1[0x46] = 0;
  param_1[0x47] = 0;
  if (((*param_1 == 0) && (*(short *)(param_1 + 0x56) != 0)) &&
     (*(char *)(*(longlong *)(param_1 + 0x88) + 8) != '\0')) {
    *(short *)(param_1 + 0x56) = *(short *)(param_1 + 0x56) + -1;
    return 0;
  }
  uVar1 = FUN_140047af0(param_1);
  return uVar1;
}

