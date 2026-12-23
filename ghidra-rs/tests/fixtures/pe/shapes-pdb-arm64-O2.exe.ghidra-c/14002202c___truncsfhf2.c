
float2 __truncsfhf2(float param_1)

{
  ushort uVar1;
  float fVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  ushort uVar6;
  
  fVar2 = ABS(param_1);
  if ((int)fVar2 + 0xc7800000U < (int)fVar2 + 0xb8800000U) {
    uVar1 = (short)((uint)fVar2 >> 0xd) + 0x4000;
    if (((uint)param_1 & 0x1fff) == 0x1000) {
      uVar1 = uVar1 + ((ushort)((uint)fVar2 >> 0xd) & 1);
    }
    uVar6 = (short)((uint)fVar2 >> 0xd) + 0x4001;
    if (((uint)param_1 & 0x1fff) < 0x1001) {
      uVar6 = uVar1;
    }
  }
  else if ((uint)fVar2 < 0x7f800001) {
    uVar5 = (uint)fVar2 >> 0x17;
    if (uVar5 < 0x8f) {
      if (0x71 - uVar5 < 0x18) {
        uVar3 = (uint)param_1 & 0x7fffff | 0x800000;
        uVar4 = uVar3 >> (ulonglong)(0x71 - uVar5 & 0x1f);
        uVar1 = (ushort)(uVar4 >> 0xd);
        uVar5 = uVar4 & 0x1fff | (uint)(uVar3 << (ulonglong)(uVar5 + 0xf & 0x1f) != 0);
        uVar6 = uVar1;
        if (uVar5 == 0x1000) {
          uVar6 = ((ushort)(uVar4 >> 0xd) & 1) + uVar1;
        }
        if (0x1000 < uVar5) {
          uVar6 = uVar1 + 1;
        }
      }
      else {
        uVar6 = 0;
      }
    }
    else {
      uVar6 = 0x7c00;
    }
  }
  else {
    uVar6 = (ushort)((uint)fVar2 >> 0xd) & 0x1ff | 0x7e00;
  }
  return (float2)(uVar6 | (ushort)(((uint)param_1 >> 0x1f) << 0xf));
}

