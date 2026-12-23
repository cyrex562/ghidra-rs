
float2 __cdecl __truncsfhf2(float param_1)

{
  ushort uVar1;
  uint uVar2;
  float fVar3;
  ushort uVar4;
  uint uVar5;
  
  fVar3 = ABS(param_1);
  if ((int)fVar3 + 0xc7800000U < (int)fVar3 + 0xb8800000U) {
    uVar1 = (ushort)((uint)fVar3 >> 0xd);
    uVar4 = uVar1 + 0x4000;
    if (((uint)param_1 & 0x1fff) < 0x1001) {
      if (((uint)param_1 & 0x1fff) == 0x1000) {
        uVar4 = uVar4 + (uVar1 & 1);
      }
    }
    else {
      uVar4 = uVar1 + 0x4001;
    }
  }
  else if ((uint)fVar3 < 0x7f800001) {
    uVar4 = 0x7c00;
    if ((uint)fVar3 < 0x47800000) {
      uVar2 = 0x71 - ((uint)fVar3 >> 0x17);
      if (uVar2 < 0x18) {
        uVar5 = (uint)param_1 & 0x7fffff | 0x800000;
        uVar2 = uVar5 >> ((byte)uVar2 & 0x1f);
        uVar5 = uVar2 & 0x1fff | (uint)(uVar5 << ((char)((uint)fVar3 >> 0x17) + 0xfU & 0x1f) != 0);
        uVar4 = (ushort)(uVar2 >> 0xd);
        if (uVar5 < 0x1001) {
          if (uVar5 == 0x1000) {
            uVar4 = (uVar4 & 1) + uVar4;
          }
        }
        else {
          uVar4 = uVar4 + 1;
        }
      }
      else {
        uVar4 = 0;
      }
    }
  }
  else {
    uVar4 = (ushort)((uint)fVar3 >> 0xd) & 0x1ff | 0x7e00;
  }
  return (float2)(uVar4 | (ushort)((uint)param_1 >> 0x10) & 0x8000);
}

