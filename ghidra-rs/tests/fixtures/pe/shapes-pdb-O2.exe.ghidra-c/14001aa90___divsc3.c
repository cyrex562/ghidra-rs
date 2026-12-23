
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi __cdecl
__divsc3(float param_1,float param_2,float param_3,float param_4)

{
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar1;
  uint uVar2;
  undefined4 extraout_EAX;
  int iVar3;
  uint uVar4;
  int iVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  float local_80;
  
  fVar8 = ABS(param_3);
  fVar6 = ABS(param_4);
  fVar7 = fVar6;
  if (fVar6 <= fVar8) {
    fVar7 = fVar8;
  }
  uVar2 = ~-(uint)NAN(fVar8) & (uint)fVar7 | -(uint)NAN(fVar8) & (uint)fVar6;
  uVar4 = uVar2 >> 0x17;
  if (uVar4 == 0xff) {
    iVar5 = -(uint)(uVar2 < 0x7f800001) + -0x80000000;
    uVar4 = -(uint)(uVar2 < 0x7f800001) + 1;
joined_r0x00014001ab4f:
    iVar3 = 0;
    if (1 < uVar4) {
      param_3 = ldexp__func_86(param_3,-iVar5);
      param_4 = ldexp__func_86(param_4,-iVar5);
      iVar3 = iVar5;
    }
  }
  else {
    if (uVar4 != 0) {
      iVar5 = uVar4 - 0x7f;
      uVar4 = uVar4 + 0x7fffff82;
      goto joined_r0x00014001ab4f;
    }
    if (uVar2 != 0) {
      iVar3 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> iVar3 == 0; iVar3 = iVar3 + -1) {
        }
      }
      iVar5 = iVar3 + -0x95;
      uVar4 = iVar3 + 0x7fffff6c;
      goto joined_r0x00014001ab4f;
    }
    iVar3 = 0;
    iVar5 = -0x80000000;
  }
  fVar6 = param_4 * param_4 + param_3 * param_3;
  local_80 = ldexp__func_86((param_2 * param_4 + param_1 * param_3) / fVar6,-iVar3);
  fVar7 = ldexp__func_86((param_2 * param_3 - param_1 * param_4) / fVar6,-iVar3);
  if ((NAN(local_80)) && (!(!NAN(fVar7) && !NAN(fVar7)))) {
    if (((fVar6 != 0.0) || (NAN(fVar6))) || ((NAN(param_1) && (NAN(param_2))))) {
      auVar9._0_4_ = -(uint)(ABS(param_1) == INFINITY);
      auVar9._4_4_ = -(uint)(ABS(param_1) == INFINITY);
      auVar9._8_4_ = -(uint)(ABS(param_2) == INFINITY);
      auVar9._12_4_ = -(uint)(ABS(param_2) == INFINITY);
      iVar3 = movmskpd(extraout_EAX,auVar9);
      fVar6 = 0.0;
      if (((iVar3 == 0) || (fVar6 = ABS(param_3), 0x7f7fffff < (uint)fVar6)) ||
         (fVar6 = ABS(param_4), 0x7f7fffff < (uint)fVar6)) {
        if (iVar5 != 0x7fffffff) goto LAB_14001ad67;
        auVar10._0_4_ = -(uint)(-0x800001 < (int)-ABS(param_1));
        auVar10._4_4_ = -(uint)(-0x800001 < (int)-ABS(param_1));
        auVar10._8_4_ = -(uint)(-0x800001 < (int)-ABS(param_2));
        auVar10._12_4_ = -(uint)(-0x800001 < (int)-ABS(param_2));
        uVar4 = movmskpd(fVar6,auVar10);
        if ((((uVar4 ^ 3) & 1) == 0) || ((byte)((byte)(uVar4 ^ 3) >> 1) == 0)) goto LAB_14001ad67;
        fVar7 = (float)((uint)param_4 & 0x80000000 | -(uint)(ABS(param_4) == INFINITY) & 0x3f800000)
        ;
        fVar8 = (float)((uint)param_3 & 0x80000000 | -(uint)(ABS(param_3) == INFINITY) & 0x3f800000)
        ;
        fVar6 = 0.0;
        local_80 = (param_1 * fVar8 + param_2 * fVar7) * 0.0;
        fVar7 = param_2 * fVar8 - param_1 * fVar7;
      }
      else {
        fVar7 = (float)((uint)param_1 & 0x80000000 | -(uint)(ABS(param_1) == INFINITY) & 0x3f800000)
        ;
        fVar8 = (float)((uint)param_2 & 0x80000000 | -(uint)(ABS(param_2) == INFINITY) & 0x3f800000)
        ;
        fVar6 = INFINITY;
        local_80 = (param_3 * fVar7 - param_4 * fVar8) * INFINITY;
        fVar7 = param_3 * fVar8 - param_4 * fVar7;
      }
      fVar7 = fVar7 * fVar6;
    }
    else {
      fVar7 = (float)((uint)param_3 & 0x80000000 | (uint)DAT_14002c9c0);
      local_80 = param_1 * fVar7;
      fVar7 = param_2 * fVar7;
    }
  }
LAB_14001ad67:
  cVar1.imag = fVar7;
  cVar1.real = local_80;
  return cVar1;
}

