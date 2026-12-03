
ulonglong FUN_140025010(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  uVar2 = (uint)(param_1 >> 0x34) & 0x7ff;
  uVar1 = 0;
  if (0x3fe < uVar2) {
    if (uVar2 - 0x41e < 0xffffffe1) {
      return (ulonglong)(((longlong)param_1 < 0) + 0x7fffffff);
    }
    uVar3 = (param_1 & 0xfffffffffffff) + 0x10000000000000 >>
            (0x33U - (char)(param_1 >> 0x34) & 0x3f);
    uVar1 = (ulonglong)(uint)-(int)uVar3;
    if (-1 < (longlong)param_1) {
      uVar1 = uVar3 & 0xffffffff;
    }
  }
  return uVar1;
}

