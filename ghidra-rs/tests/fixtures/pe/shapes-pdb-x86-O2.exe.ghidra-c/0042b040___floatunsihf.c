
float2 __cdecl __floatunsihf(uint param_1)

{
  int iVar1;
  byte bVar2;
  float2 in_AX;
  byte local_18;
  
  if (param_1 != 0) {
    iVar1 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar2 = (byte)iVar1;
    local_18 = bVar2 ^ 0x1f;
    if (10 < bVar2) {
      for (; (param_1 & 1) == 0; param_1 = param_1 >> 1 | 0x80000000) {
      }
      if (0xf < bVar2) {
        return (float2)iVar1;
      }
    }
    in_AX = (float2)((ushort)(byte)(0x2e - local_18) << 10);
  }
  return in_AX;
}

