
int __cdecl __fixhfsi(float2 param_1)

{
  ushort uVar1;
  uint uVar2;
  byte bVar3;
  ushort uVar4;
  uint uVar5;
  ushort uVar6;
  undefined8 in_XMM0_Qa;
  
  uVar1 = (ushort)in_XMM0_Qa;
  uVar4 = uVar1 >> 10 & 0x1f;
  uVar2 = 0;
  if (0xe < uVar4) {
    if (uVar4 == 0x1f) {
      return ((short)uVar1 < 0) + 0x7fffffff;
    }
    uVar6 = uVar1 & 0x3ff | 0x400;
    bVar3 = (byte)((ulonglong)in_XMM0_Qa >> 8) >> 2;
    if (uVar4 < 0x19) {
      uVar5 = (uint)(uVar6 >> (9 - bVar3 & 0xf));
    }
    else {
      uVar5 = (uint)uVar6 << (bVar3 + 7 & 0x1f);
    }
    uVar2 = -uVar5;
    if (-1 < (short)uVar1) {
      uVar2 = uVar5;
    }
  }
  return uVar2;
}

