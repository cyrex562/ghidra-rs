
compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi __cdecl
__mulsc3(float param_1,float param_2,float param_3,float param_4)

{
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar1;
  float fVar2;
  undefined4 uVar3;
  int iVar4;
  float fVar5;
  float fVar6;
  float fVar8;
  float fVar9;
  float fVar10;
  undefined1 auVar7 [16];
  uint uVar11;
  uint uVar12;
  float local_70;
  
  fVar6 = param_3 * param_1;
  fVar8 = param_4 * param_2;
  fVar9 = param_3 * param_2;
  fVar10 = param_4 * param_1;
  local_70 = fVar6 - fVar8;
  fVar5 = fVar9 + fVar10;
  if ((NAN(local_70)) && (NAN(fVar5) || NAN(fVar5))) {
    uVar11 = 0x3f800000;
    uVar12 = uVar11;
    if ((ABS(param_1) == INFINITY) || (uVar12 = 0, ABS(param_2) == INFINITY)) {
      param_1 = (float)(uVar12 | (uint)param_1 & 0x80000000);
      fVar2 = ABS(param_2);
      if (fVar2 != INFINITY) {
        uVar11 = 0;
      }
      param_2 = (float)((uint)param_2 & 0x80000000 | uVar11);
      param_3 = (float)(~-(uint)NAN(param_3) & (uint)param_3 |
                       -(uint)NAN(param_3) & (uint)param_3 & 0x80000000);
      uVar3 = (undefined4)CONCAT71((uint7)(uint3)((uint)fVar2 >> 8),1);
      if (NAN(param_4)) {
        param_4 = (float)((uint)param_4 & 0x80000000);
      }
    }
    else {
      uVar3 = 0;
    }
    uVar11 = 0x3f800000;
    uVar12 = uVar11;
    if ((ABS(param_3) == INFINITY) || (uVar12 = 0, ABS(param_4) == INFINITY)) {
      param_3 = (float)(uVar12 | (uint)param_3 & 0x80000000);
      if (ABS(param_4) != INFINITY) {
        uVar11 = 0;
      }
      param_4 = (float)((uint)param_4 & 0x80000000 | uVar11);
      param_1 = (float)(~-(uint)NAN(param_1) & (uint)param_1 |
                       -(uint)NAN(param_1) & (uint)param_1 & 0x80000000);
      if (NAN(param_2)) {
        param_2 = (float)((uint)param_2 & 0x80000000);
      }
    }
    else if ((char)uVar3 == '\0') {
      auVar7._0_4_ = -(uint)(ABS(fVar6) == INFINITY);
      auVar7._4_4_ = -(uint)(ABS(fVar8) == INFINITY);
      auVar7._8_4_ = -(uint)(ABS(fVar9) == INFINITY);
      auVar7._12_4_ = -(uint)(ABS(fVar10) == INFINITY);
      iVar4 = movmskps(uVar3,auVar7);
      if (iVar4 == 0) goto LAB_14001c36c;
      param_1 = (float)(~-(uint)NAN(param_1) & (uint)param_1 |
                       -(uint)NAN(param_1) & (uint)param_1 & 0x80000000);
      param_2 = (float)(~-(uint)NAN(param_2) & (uint)param_2 |
                       -(uint)NAN(param_2) & (uint)param_2 & 0x80000000);
      param_3 = (float)(~-(uint)NAN(param_3) & (uint)param_3 |
                       -(uint)NAN(param_3) & (uint)param_3 & 0x80000000);
      if (NAN(param_4)) {
        param_4 = (float)((uint)param_4 & 0x80000000);
      }
    }
    local_70 = (param_1 * param_3 - param_2 * param_4) * INFINITY;
    fVar5 = (param_2 * param_3 + param_1 * param_4) * INFINITY;
  }
LAB_14001c36c:
  cVar1.imag = fVar5;
  cVar1.real = local_70;
  return cVar1;
}

