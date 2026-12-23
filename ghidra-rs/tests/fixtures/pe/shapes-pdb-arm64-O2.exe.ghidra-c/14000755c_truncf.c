
float truncf(float param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    uVar1 = uVar2 - 0x76;
    if (uVar2 < 0x7f) {
      uVar1 = 1;
    }
    uVar2 = 0xffffffff >> (ulonglong)(uVar1 & 0x1f);
    if ((uVar2 & (uint)param_1) != 0) {
      param_1 = (float)((uint)param_1 & (uVar2 ^ 0xffffffff));
    }
  }
  return param_1;
}

