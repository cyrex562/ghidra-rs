
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float __cdecl ldexp__func_86(float param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  float fVar4;
  int iVar5;
  
  if ((NAN(param_1)) || (0x7f7fffff < (uint)ABS(param_1))) {
    return param_1;
  }
  fVar4 = (float)((uint)param_1 & 0x80000000);
  uVar3 = 0x1f;
  if ((int)param_1 * 2 != 0) {
    for (; (uint)((int)param_1 * 2) >> uVar3 == 0; uVar3 = uVar3 - 1) {
    }
  }
  uVar3 = (uVar3 ^ 0xffffffe0) + 9;
  if ((uint)ABS(param_1) >> 0x17 != 0) {
    uVar3 = (uint)ABS(param_1) >> 0x17;
  }
  if (param_2 < 0) {
    if (param_2 <= (int)-uVar3) {
      if (param_2 < (int)(-0x17 - uVar3)) {
        return fVar4;
      }
      iVar5 = 1 - (param_2 + uVar3);
      if (-param_2 < iVar5) {
        iVar5 = -param_2;
      }
      uVar1 = 0;
      for (fVar4 = param_1; ((uint)fVar4 & 1) == 0; fVar4 = (float)((uint)fVar4 >> 1 | 0x80000000))
      {
        uVar1 = uVar1 + 1;
      }
      uVar2 = iVar5 - 1U & 0x1f;
      return (float)((uint)param_1 & 0x80000000 |
                    ~(uint)(uVar1 == uVar2) &
                    (((uint)(0 < (int)uVar3) << 0x17 | (uint)param_1 & 0x7fffff) >> (sbyte)uVar2) +
                    1 >> 1);
    }
  }
  else {
    if ((int)(0xfe - uVar3) < param_2) {
      return (float)((uint)param_1 & 0x80000000 | (uint)DAT_140059330);
    }
    iVar5 = uVar3 + param_2;
    if (iVar5 == 0 || SCARRY4(uVar3,param_2) != iVar5 < 0) {
      return (float)((int)param_1 << ((byte)param_2 & 0x1f) | (uint)fVar4);
    }
    if ((int)uVar3 < 1) {
      return (float)((int)param_1 << (1U - (char)uVar3 & 0x1f) & 0x7fffffU | iVar5 * 0x800000 |
                    (uint)fVar4);
    }
  }
  return (float)(param_2 * 0x800000 + (int)param_1);
}

