
float2 FUN_1400069ac(float2 param_1)

{
  uint uVar1;
  uint uVar2;
  float fVar3;
  
  fVar3 = (float)param_1;
  uVar2 = (uint)fVar3 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    uVar1 = uVar2 - 0x76;
    if (uVar2 < 0x7f) {
      uVar1 = 1;
    }
    uVar2 = 0xffffffff >> (ulonglong)(uVar1 & 0x1f);
    if ((uVar2 & (uint)fVar3) != 0) {
      param_1 = (float2)(float)((uint)fVar3 & (uVar2 ^ 0xffffffff));
    }
  }
  return param_1;
}

