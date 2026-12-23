
long64 __cdecl __fixhfdi(float2 param_1)

{
  ushort uVar1;
  long64 lVar2;
  ulonglong uVar3;
  ushort uVar4;
  ushort uVar5;
  ulonglong uVar6;
  undefined8 in_XMM0_Qa;
  
  uVar1 = (ushort)in_XMM0_Qa;
  uVar4 = uVar1 >> 10 & 0x1f;
  if (uVar4 < 0xf) {
    return 0;
  }
  if (uVar4 == 0x1f) {
    lVar2 = -0x8000000000000000;
    if (-1 < (short)uVar1) {
      lVar2 = 0x7fffffffffffffff;
    }
    return lVar2;
  }
  uVar5 = uVar1 & 0x3ff | 0x400;
  if (uVar4 < 0x19) {
    uVar6 = (ulonglong)(uVar5 >> (9 - ((byte)((ulonglong)in_XMM0_Qa >> 8) >> 2) & 0xf));
  }
  else {
    uVar6 = (ulonglong)uVar5 << ((char)uVar4 + 0x27U & 0x3f);
  }
  uVar3 = -uVar6;
  if (-1 < (short)uVar1) {
    uVar3 = uVar6;
  }
  return uVar3;
}

