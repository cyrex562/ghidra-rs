
ulonglong FUN_180021d9c(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar4 = (param_1 & 0xfc00) >> 10 & 0x1f;
  if (uVar4 < 0xf) {
    return 0;
  }
  if (uVar4 == 0x1f) {
    return (longlong)((ulonglong)(uint)(int)(short)param_1 << 0x20) >> 0x2f ^ 0x7fffffffffffffff;
  }
  uVar1 = param_1 & 0x3ff | 0x400;
  uVar3 = (ulonglong)(uVar1 >> (ulonglong)(9 - (param_1 >> 10 & 0x3f) & 0xf));
  if (0x18 < uVar4) {
    uVar3 = (ulonglong)uVar1 << ((ulonglong)(uVar4 + 0x27) & 0x3f);
  }
  uVar2 = -uVar3;
  if (-1 < (short)param_1) {
    uVar2 = uVar3;
  }
  return uVar2;
}

