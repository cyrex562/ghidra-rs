
ulong64 __cdecl __fixunshfdi(float2 param_1)

{
  ulong64 uVar1;
  byte bVar2;
  ushort uVar3;
  ushort uVar4;
  undefined8 in_XMM0_Qa;
  
  uVar4 = (ushort)in_XMM0_Qa;
  uVar3 = uVar4 >> 10 & 0x1f;
  if (uVar3 < 0xf || (short)uVar4 < 0) {
    return 0;
  }
  uVar1 = 0xffffffffffffffff;
  if (uVar3 != 0x1f) {
    uVar4 = uVar4 & 0x3ff | 0x400;
    bVar2 = (byte)((ulonglong)in_XMM0_Qa >> 8) >> 2;
    if (uVar3 < 0x19) {
      return (ulonglong)(uVar4 >> (9 - bVar2 & 0xf));
    }
    uVar1 = (ulonglong)uVar4 << (bVar2 + 0x27 & 0x3f);
  }
  return uVar1;
}

