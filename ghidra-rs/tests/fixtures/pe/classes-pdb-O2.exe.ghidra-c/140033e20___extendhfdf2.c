
double __cdecl __extendhfdf2(float2 param_1)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  ushort in_XMM0_Wa;
  
  uVar3 = in_XMM0_Wa & 0x7fff;
  if ((uVar3 - 0x400 & 0xffff) < 0x7800) {
    uVar4 = ((ulonglong)uVar3 << 0x2a) + 0x3f00000000000000;
  }
  else if (uVar3 < 0x7c00) {
    uVar2 = (ushort)uVar3;
    if (uVar2 == 0) {
      uVar4 = 0;
    }
    else {
      uVar1 = 0xf;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar5 = (uVar1 ^ 0xf) + 0x1b & 0x1f;
      uVar4 = (ulonglong)(0x3f1 - uVar5) << 0x34 |
              (ulonglong)uVar3 << ((char)uVar5 + 0x2aU & 0x3f) ^ 0x10000000000000;
    }
  }
  else {
    uVar4 = ((ulonglong)uVar3 | 0x1ffc00) << 0x2a;
  }
  return (double)((ulonglong)(in_XMM0_Wa & 0x8000) << 0x30 | uVar4);
}

