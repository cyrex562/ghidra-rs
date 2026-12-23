
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi __cdecl
__divsc3(float param_1,float param_2,float param_3,float param_4)

{
  uint uVar1;
  ulonglong uVar2;
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar3;
  undefined4 extraout_EAX;
  int iVar4;
  uint uVar5;
  int iVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  float in_stack_ffffffb0;
  int in_stack_ffffffb4;
  
  fVar9 = ABS(param_3);
  fVar7 = ABS(param_4);
  fVar8 = fVar7;
  if (fVar7 <= fVar9) {
    fVar8 = fVar9;
  }
  uVar1 = ~-(uint)NAN(fVar9) & (uint)fVar8 | -(uint)NAN(fVar9) & (uint)fVar7;
  uVar5 = uVar1 >> 0x17;
  if (uVar5 == 0xff) {
    iVar6 = -(uint)(uVar1 < 0x7f800001) + -0x80000000;
    uVar5 = -(uint)(uVar1 < 0x7f800001) + 1;
joined_r0x00422778:
    if (1 < uVar5) {
      ldexp__func_86(in_stack_ffffffb0,in_stack_ffffffb4);
      ldexp__func_86(in_stack_ffffffb0,in_stack_ffffffb4);
    }
  }
  else {
    if (uVar5 != 0) {
      iVar6 = uVar5 - 0x7f;
      uVar5 = uVar5 + 0x7fffff82;
      goto joined_r0x00422778;
    }
    if (uVar1 != 0) {
      iVar4 = 0x1f;
      if (uVar1 != 0) {
        for (; uVar1 >> iVar4 == 0; iVar4 = iVar4 + -1) {
        }
      }
      iVar6 = iVar4 + -0x95;
      uVar5 = iVar4 + 0x7fffff6c;
      goto joined_r0x00422778;
    }
    iVar6 = -0x80000000;
  }
  fVar9 = param_4 * param_4 + param_3 * param_3;
  fVar8 = (param_2 * param_4 + param_1 * param_3) / fVar9;
  ldexp__func_86(in_stack_ffffffb0,in_stack_ffffffb4);
  fVar7 = (param_2 * param_3 - param_1 * param_4) / fVar9;
  ldexp__func_86(in_stack_ffffffb0,in_stack_ffffffb4);
  if ((NAN(fVar8)) && (!(!NAN(fVar7) && !NAN(fVar7)))) {
    if (((fVar9 != 0.0) || (NAN(fVar9))) || ((NAN(param_1) && (NAN(param_2))))) {
      auVar11._0_4_ = -(uint)(ABS(param_1) == INFINITY);
      auVar11._4_4_ = -(uint)(ABS(param_1) == INFINITY);
      auVar11._8_4_ = -(uint)(ABS(param_2) == INFINITY);
      auVar11._12_4_ = -(uint)(ABS(param_2) == INFINITY);
      iVar4 = movmskpd(extraout_EAX,auVar11);
      fVar9 = 0.0;
      if ((iVar4 == 0) ||
         ((fVar9 = ABS(param_3), 0x7f7fffff < (uint)fVar9 ||
          (fVar9 = ABS(param_4), 0x7f7fffff < (uint)fVar9)))) {
        if (iVar6 != 0x7fffffff) goto LAB_00422a12;
        auVar12._0_4_ = -(uint)(-0x800001 < (int)-ABS(param_1));
        auVar12._4_4_ = -(uint)(-0x800001 < (int)-ABS(param_1));
        auVar12._8_4_ = -(uint)(-0x800001 < (int)-ABS(param_2));
        auVar12._12_4_ = -(uint)(-0x800001 < (int)-ABS(param_2));
        uVar5 = movmskpd(fVar9,auVar12);
        if ((((uVar5 ^ 3) & 1) == 0) || ((byte)((byte)(uVar5 ^ 3) >> 1) == 0)) goto LAB_00422a12;
        fVar7 = (float)((uint)param_4 & 0x80000000 | -(uint)(ABS(param_4) == INFINITY) & 0x3f800000)
        ;
        fVar10 = (float)((uint)param_3 & 0x80000000 | -(uint)(ABS(param_3) == INFINITY) & 0x3f800000
                        );
        fVar9 = 0.0;
        fVar8 = (param_1 * fVar10 + param_2 * fVar7) * 0.0;
        fVar7 = param_2 * fVar10 - param_1 * fVar7;
      }
      else {
        uVar2 = CONCAT44(param_2,param_1) & 0x8000000080000000 |
                CONCAT44(-(uint)(ABS(param_2) == INFINITY),-(uint)(ABS(param_1) == INFINITY)) &
                0x3f8000003f800000;
        fVar9 = INFINITY;
        fVar7 = (float)uVar2;
        fVar10 = (float)(uVar2 >> 0x20);
        fVar8 = (param_3 * fVar7 - param_4 * fVar10) * INFINITY;
        fVar7 = param_3 * fVar10 - param_4 * fVar7;
      }
      fVar7 = fVar7 * fVar9;
    }
    else {
      fVar7 = (float)((uint)param_3 & 0x80000000 | (uint)DAT_004389e0);
      fVar8 = param_1 * fVar7;
      fVar7 = param_2 * fVar7;
    }
  }
LAB_00422a12:
  cVar3.imag = fVar7;
  cVar3.real = fVar8;
  return cVar3;
}

