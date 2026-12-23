
float __cdecl truncf(float param_1)

{
  byte bVar1;
  uint uVar2;
  
  uVar2 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    bVar1 = 1;
    if (0x7e < uVar2) {
      bVar1 = (char)((uint)param_1 >> 0x17) + 0x8a;
    }
    uVar2 = 0xffffffff >> (bVar1 & 0x1f);
    if ((uVar2 & (uint)param_1) != 0) {
      param_1 = (float)(~uVar2 & (uint)param_1);
    }
  }
  return param_1;
}

