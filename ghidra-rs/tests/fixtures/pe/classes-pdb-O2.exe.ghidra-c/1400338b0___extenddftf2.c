
float16 * __cdecl __extenddftf2(float16 *__return_storage_ptr__,double param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  byte bVar6;
  undefined1 in_XMM0 [16];
  
  uVar3 = in_XMM0._0_8_ & 0x7fffffffffffffff;
  if ((uint)(uVar3 + 0xfff0000000000000 >> 0x35) < 0x3ff) {
    uVar4 = uVar3 >> 4;
    uVar3 = uVar4 + 0x3c00000000000000;
  }
  else if ((uint)(uVar3 >> 0x34) < 0x7ff) {
    if (uVar3 == 0) {
      uVar3 = 0;
      uVar4 = 0;
    }
    else {
      uVar1 = 0x3f;
      if (uVar3 != 0) {
        for (; uVar3 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      bVar6 = (char)(uVar1 ^ 0x3f) + 0x31;
      uVar5 = uVar3 << (bVar6 & 0x3f);
      uVar4 = uVar5;
      uVar3 = 0L << (bVar6 & 0x3f) | uVar3 >> 0x40 - (bVar6 & 0x3f);
      if ((bVar6 & 0x40) != 0) {
        uVar4 = 0;
        uVar3 = uVar5;
      }
      uVar3 = (ulonglong)(0x3c01 - ((int)(uVar1 ^ 0x3f) + 0x75U & 0x7f)) << 0x30 |
              uVar3 ^ 0x1000000000000;
    }
  }
  else {
    uVar4 = uVar3 >> 4;
    uVar3 = uVar4 | 0x7fff000000000000;
  }
  uVar2 = movmskpd((int)uVar4,in_XMM0);
  return (float16 *)((ulonglong)uVar2 << 0x3f | uVar3);
}

