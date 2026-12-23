
compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi __cdecl
__mulsc3(float param_1,float param_2,float param_3,float param_4)

{
  undefined1 auVar1 [16];
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar2;
  undefined4 uVar3;
  int iVar4;
  uint uVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  uint uVar11;
  float local_58;
  float local_50;
  float local_40;
  
  fVar7 = param_3 * param_1;
  fVar8 = param_4 * param_2;
  fVar9 = param_3 * param_2;
  fVar10 = param_4 * param_1;
  local_58 = fVar7 - fVar8;
  fVar6 = fVar9 + fVar10;
  if ((NAN(local_58)) && (NAN(fVar6) || NAN(fVar6))) {
    uVar11 = 0x3f800000;
    uVar5 = 0x3f800000;
    local_40 = param_1;
    if ((ABS(param_1) == INFINITY) || (uVar5 = 0, ABS(param_2) == INFINITY)) {
      local_40 = (float)(uVar5 | (uint)param_1 & 0x80000000);
      if (ABS(param_2) != INFINITY) {
        uVar11 = 0;
      }
      uVar3 = CONCAT31((int3)((uint)ABS(param_2) >> 8),1);
      local_50 = (float)((uint)param_2 & 0x80000000 | uVar11);
      param_3 = (float)(~-(uint)NAN(param_3) & (uint)param_3 |
                       (uint)param_3 & 0x80000000 & -(uint)NAN(param_3));
      if (NAN(param_4)) {
        param_4 = (float)((uint)param_4 & 0x80000000);
      }
    }
    else {
      local_50 = param_2;
      uVar3 = 0;
    }
    uVar5 = 0x3f800000;
    uVar11 = 0x3f800000;
    if ((ABS(param_3) == INFINITY) || (uVar11 = 0, ABS(param_4) == INFINITY)) {
      param_3 = (float)(uVar11 | (uint)param_3 & 0x80000000);
      if (ABS(param_4) != INFINITY) {
        uVar5 = 0;
      }
      param_4 = (float)((uint)param_4 & 0x80000000 | uVar5);
      local_40 = (float)(~-(uint)NAN(local_40) & (uint)local_40 |
                        (uint)local_40 & 0x80000000 & -(uint)NAN(local_40));
      if (NAN(local_50)) {
        local_50 = (float)((uint)local_50 & 0x80000000);
      }
    }
    else if ((char)uVar3 == '\0') {
      auVar1._4_4_ = -(uint)(ABS(fVar8) == INFINITY);
      auVar1._0_4_ = -(uint)(ABS(fVar7) == INFINITY);
      auVar1._8_4_ = -(uint)(ABS(fVar9) == INFINITY);
      auVar1._12_4_ = -(uint)(ABS(fVar10) == INFINITY);
      iVar4 = movmskps(uVar3,auVar1);
      if (iVar4 == 0) goto LAB_00424b60;
      local_40 = (float)(~-(uint)NAN(local_40) & (uint)local_40 |
                        (uint)local_40 & 0x80000000 & -(uint)NAN(local_40));
      local_50 = (float)(~-(uint)NAN(local_50) & (uint)local_50 |
                        (uint)local_50 & 0x80000000 & -(uint)NAN(local_50));
      param_3 = (float)(~-(uint)NAN(param_3) & (uint)param_3 |
                       (uint)param_3 & 0x80000000 & -(uint)NAN(param_3));
      if (NAN(param_4)) {
        param_4 = (float)((uint)param_4 & 0x80000000);
      }
    }
    local_58 = (local_40 * param_3 - local_50 * param_4) * INFINITY;
    fVar6 = (local_50 * param_3 + local_40 * param_4) * INFINITY;
  }
LAB_00424b60:
  cVar2.imag = fVar6;
  cVar2.real = local_58;
  return cVar2;
}

