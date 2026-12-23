
float2 __cdecl ldexp__func_90(float2 param_1,int param_2)

{
  ushort uVar1;
  float2 extraout_AX;
  uint uVar2;
  uint uVar3;
  int iVar4;
  float2 in_XMM0_Wa;
  float fVar5;
  
  fVar5 = __extendhfsf2(param_1);
  if (NAN(fVar5)) {
    return extraout_AX;
  }
  if (0x7bff < (ushort)ABS(in_XMM0_Wa)) {
    return in_XMM0_Wa;
  }
  uVar3 = (ushort)in_XMM0_Wa >> 10 & 0x1f;
  if (((ushort)in_XMM0_Wa >> 10 & 0x1f) == 0) {
    uVar1 = 0xf;
    if ((ushort)((short)in_XMM0_Wa * 2) != 0) {
      for (; (ushort)((short)in_XMM0_Wa * 2) >> uVar1 == 0; uVar1 = uVar1 - 1) {
      }
    }
    uVar3 = 5 - (uVar1 ^ 0xf);
  }
  if (param_2 < 0) {
    if ((int)-uVar3 < param_2) {
LAB_140025ffc:
      return (float2)((short)in_XMM0_Wa + (short)param_2 * 0x400);
    }
    if ((int)(-10 - uVar3) <= param_2) {
      iVar4 = 1 - (param_2 + uVar3);
      if (-param_2 < iVar4) {
        iVar4 = -param_2;
      }
      for (uVar2 = (ushort)in_XMM0_Wa | 0x10000; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x80000000)
      {
      }
      return (float2)(((((uint)(0 < (int)uVar3) << 10 | (ushort)in_XMM0_Wa & 0x3ff) >>
                       ((char)iVar4 - 1U & 0xf)) + 1 & 0xffff) >> 1);
    }
  }
  else {
    if ((int)(0x1e - uVar3) < param_2) {
      return in_XMM0_Wa;
    }
    iVar4 = uVar3 + param_2;
    if (iVar4 == 0 || SCARRY4(uVar3,param_2) != iVar4 < 0) {
      in_XMM0_Wa = (float2)((short)in_XMM0_Wa << ((byte)param_2 & 0x1f));
    }
    else {
      if (0 < (int)uVar3) goto LAB_140025ffc;
      in_XMM0_Wa = (float2)((short)in_XMM0_Wa << (1U - (char)uVar3 & 0x1f) & 0x3ffU |
                           (short)iVar4 * 0x400);
    }
  }
  return in_XMM0_Wa;
}

