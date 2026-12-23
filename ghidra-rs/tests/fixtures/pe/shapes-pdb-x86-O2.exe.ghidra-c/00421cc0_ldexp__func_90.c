
float2 __cdecl ldexp__func_90(float2 param_1,int param_2)

{
  short sVar1;
  float2 extraout_AX;
  float2 fVar2;
  uint uVar3;
  ushort uVar4;
  int in_ECX;
  ushort uVar5;
  uint uVar6;
  ushort uVar7;
  int iVar8;
  float fVar9;
  
  fVar9 = __extendhfsf2(param_1);
  if (NAN(fVar9)) {
    return extraout_AX;
  }
  if (0x7bff < (ushort)ABS(param_1)) {
    return ABS(param_1);
  }
  fVar2 = (float2)((ushort)param_1 & 0x8000);
  uVar6 = (ushort)param_1 >> 10 & 0x1f;
  if (((ushort)param_1 >> 10 & 0x1f) == 0) {
    uVar4 = (short)param_1 * 2;
    uVar7 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> uVar7 == 0; uVar7 = uVar7 - 1) {
      }
    }
    uVar5 = 0x1f;
    if (uVar4 != 0) {
      uVar5 = uVar7;
    }
    uVar6 = 5 - (uVar5 ^ 0xf);
  }
  if (in_ECX < 0) {
    if ((int)-uVar6 < in_ECX) {
      return fVar2;
    }
    if ((int)(-10 - uVar6) <= in_ECX) {
      iVar8 = 1 - (in_ECX + uVar6);
      if (-in_ECX < iVar8) {
        iVar8 = -in_ECX;
      }
      sVar1 = 0;
      for (uVar3 = (ushort)param_1 | 0x10000; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
        sVar1 = sVar1 + 1;
      }
      uVar3 = iVar8 - 1U & 0xf;
      return (float2)(~(ushort)(sVar1 == (short)uVar3) &
                     (ushort)(((((uint)(0 < (int)uVar6) << 10 | (ushort)param_1 & 0x3ff) >>
                               (sbyte)uVar3) + 1 & 0xffff) >> 1));
    }
  }
  else {
    if ((int)(0x1e - uVar6) < in_ECX) {
      return fVar2;
    }
    iVar8 = uVar6 + in_ECX;
    if (iVar8 == 0 || SCARRY4(uVar6,in_ECX) != iVar8 < 0) {
      uVar7 = (short)param_1 << ((byte)in_ECX & 0x1f);
    }
    else {
      if (0 < (int)uVar6) {
        return fVar2;
      }
      uVar7 = (short)param_1 << (1U - (char)uVar6 & 0x1f) & 0x3ffU | (short)iVar8 * 0x400;
    }
    fVar2 = (float2)((ushort)fVar2 | uVar7);
  }
  return fVar2;
}

