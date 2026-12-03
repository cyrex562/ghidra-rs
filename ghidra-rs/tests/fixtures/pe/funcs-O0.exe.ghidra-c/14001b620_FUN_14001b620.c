
undefined8 FUN_14001b620(float param_1,float param_2,float param_3,float param_4)

{
  float fVar1;
  undefined4 uVar2;
  int iVar3;
  float fVar4;
  float fVar5;
  float fVar7;
  float fVar8;
  float fVar9;
  undefined1 auVar6 [16];
  uint uVar10;
  uint uVar11;
  float local_70;
  
  fVar5 = param_3 * param_1;
  fVar7 = param_4 * param_2;
  fVar8 = param_3 * param_2;
  fVar9 = param_4 * param_1;
  local_70 = fVar5 - fVar7;
  fVar4 = fVar8 + fVar9;
  if ((NAN(local_70)) && (NAN(fVar4) || NAN(fVar4))) {
    uVar10 = 0x3f800000;
    uVar11 = uVar10;
    if ((ABS(param_1) == INFINITY) || (uVar11 = 0, ABS(param_2) == INFINITY)) {
      param_1 = (float)(uVar11 | (uint)param_1 & 0x80000000);
      fVar1 = ABS(param_2);
      if (fVar1 != INFINITY) {
        uVar10 = 0;
      }
      param_2 = (float)((uint)param_2 & 0x80000000 | uVar10);
      param_3 = (float)(~-(uint)NAN(param_3) & (uint)param_3 |
                       -(uint)NAN(param_3) & (uint)param_3 & 0x80000000);
      uVar2 = (undefined4)CONCAT71((uint7)(uint3)((uint)fVar1 >> 8),1);
      if (NAN(param_4)) {
        param_4 = (float)((uint)param_4 & 0x80000000);
      }
    }
    else {
      uVar2 = 0;
    }
    uVar10 = 0x3f800000;
    uVar11 = uVar10;
    if ((ABS(param_3) == INFINITY) || (uVar11 = 0, ABS(param_4) == INFINITY)) {
      param_3 = (float)(uVar11 | (uint)param_3 & 0x80000000);
      if (ABS(param_4) != INFINITY) {
        uVar10 = 0;
      }
      param_4 = (float)((uint)param_4 & 0x80000000 | uVar10);
      param_1 = (float)(~-(uint)NAN(param_1) & (uint)param_1 |
                       -(uint)NAN(param_1) & (uint)param_1 & 0x80000000);
      if (NAN(param_2)) {
        param_2 = (float)((uint)param_2 & 0x80000000);
      }
    }
    else if ((char)uVar2 == '\0') {
      auVar6._0_4_ = -(uint)(ABS(fVar5) == INFINITY);
      auVar6._4_4_ = -(uint)(ABS(fVar7) == INFINITY);
      auVar6._8_4_ = -(uint)(ABS(fVar8) == INFINITY);
      auVar6._12_4_ = -(uint)(ABS(fVar9) == INFINITY);
      iVar3 = movmskps(uVar2,auVar6);
      if (iVar3 == 0) goto LAB_14001b89c;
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
    fVar4 = (param_2 * param_3 + param_1 * param_4) * INFINITY;
  }
LAB_14001b89c:
  return CONCAT44(fVar4,local_70);
}

