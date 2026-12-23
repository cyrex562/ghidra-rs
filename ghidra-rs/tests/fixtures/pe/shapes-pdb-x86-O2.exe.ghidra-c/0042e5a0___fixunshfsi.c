
uint __cdecl __fixunshfsi(float2 param_1)

{
  uint uVar1;
  byte bVar2;
  ushort uVar3;
  
  uVar3 = (ushort)param_1 >> 10 & 0x1f;
  uVar1 = 0;
  if ((0xe < uVar3 && -1 < (short)param_1) && (uVar1 = 0xffffffff, uVar3 != 0x1f)) {
    uVar1 = (ushort)param_1 & 0x3ff | 0x400;
    bVar2 = (byte)((ushort)param_1 >> 10);
    if (0x18 < uVar3) {
      return uVar1 << (bVar2 + 7 & 0x1f);
    }
    uVar1 = uVar1 >> (9 - bVar2 & 0xf);
  }
  return uVar1;
}

