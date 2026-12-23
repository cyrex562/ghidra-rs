
float2 __cdecl __floatunsihf(uint param_1)

{
  int iVar1;
  uint uVar2;
  byte bVar3;
  float2 in_AX;
  
  if (param_1 == 0) {
    return in_AX;
  }
  iVar1 = 0x1f;
  if (param_1 != 0) {
    for (; param_1 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  bVar3 = (byte)iVar1;
  if (10 < bVar3) {
    for (uVar2 = param_1; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x80000000) {
    }
    if (0xf < bVar3) {
      return (float2)(param_1 >> (0x14 - (bVar3 ^ 0x1f) & 0x1f));
    }
  }
  return (float2)((ushort)(byte)(0x2e - (bVar3 ^ 0x1f)) << 10);
}

