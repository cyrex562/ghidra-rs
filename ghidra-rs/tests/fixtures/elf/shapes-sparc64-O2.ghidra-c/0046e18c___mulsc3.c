
/* WARNING: Removing unreachable block (ram,0x0046e18c) */
/* WARNING: Removing unreachable block (ram,0x0046e378) */

undefined ** __mulsc3(float param_1,float param_2,float param_3,float param_4)

{
  uint uVar1;
  bool bVar2;
  undefined **ppuVar3;
  float *pfVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  float local_res7f7;
  float afStackX_7fb [170];
  
  ppuVar3 = &_GLOBAL_OFFSET_TABLE_;
  fVar10 = param_1 * param_3;
  fVar9 = param_2 * param_4;
  fVar7 = param_1 * param_4;
  fVar6 = param_2 * param_3;
  fVar5 = fVar6 + fVar7;
  pfVar4 = afStackX_7fb;
  if (((byte)(NAN(fVar10 - fVar9) * '\x03') < 3) || ((byte)(NAN(fVar5) * '\x03') < 3))
  goto LAB_0046e370;
  fVar11 = (float)fzeros();
  fVar12 = 1.0;
  fVar8 = param_4;
  if ((ABS(param_1) == INFINITY) || (fVar12 = fVar11, ABS(param_2) == INFINITY)) {
    uVar1 = (uint)param_1 & 0x80000000;
    param_1 = ABS(fVar12);
    if (uVar1 != 0) {
      param_1 = -ABS(fVar12);
    }
    if (ABS(param_2) == INFINITY) {
      fVar11 = 1.0;
    }
    uVar1 = (uint)param_2 & 0x80000000;
    param_2 = ABS(fVar11);
    if (uVar1 != 0) {
      param_2 = -ABS(fVar11);
    }
    if ((char)(NAN(param_3) * '\x03') == '\x03') {
      uVar1 = (uint)param_3 & 0x80000000;
      param_3 = (float)fzeros();
      if (uVar1 != 0) {
        param_3 = -param_3;
      }
    }
    bVar2 = true;
    if (2 < (byte)(NAN(param_4) * '\x03')) {
      bVar2 = true;
      fVar8 = (float)fzeros();
      if (((uint)param_4 & 0x80000000) != 0) {
        fVar8 = -fVar8;
      }
    }
  }
  else {
    bVar2 = false;
  }
  fVar11 = 1.0;
  if (ABS(param_3) == INFINITY) {
LAB_0046e2dc:
    uVar1 = (uint)param_3 & 0x80000000;
    param_3 = ABS(fVar11);
    if (uVar1 != 0) {
      param_3 = -ABS(fVar11);
    }
    fVar6 = (float)fzeros();
    fVar5 = fVar6;
    if (ABS(fVar8) == INFINITY) {
      fVar5 = 1.0;
    }
    fVar11 = ABS(fVar5);
    if (((uint)fVar8 & 0x80000000) != 0) {
      fVar11 = -ABS(fVar5);
    }
    if ((char)(NAN(param_1) * '\x03') == '\x03') {
      uVar1 = (uint)param_1 & 0x80000000;
      param_1 = fVar6;
      if (uVar1 != 0) {
        param_1 = -fVar6;
      }
      if (2 < (byte)(NAN(param_2) * '\x03')) goto LAB_0046e4bc;
    }
    else if ((char)(NAN(param_2) * '\x03') == '\x03') {
LAB_0046e4bc:
      uVar1 = (uint)param_2 & 0x80000000;
      param_2 = fVar6;
      if (uVar1 != 0) {
        param_2 = -fVar6;
      }
    }
  }
  else {
    if (ABS(fVar8) == INFINITY) {
      fVar11 = (float)fzeros();
      goto LAB_0046e2dc;
    }
    fVar11 = fVar8;
    if (!bVar2) {
      if ((((ABS(fVar6) != INFINITY) && (ABS(fVar7) != INFINITY)) && (ABS(fVar10) != INFINITY)) &&
         (ABS(fVar9) != INFINITY)) goto LAB_0046e370;
      if ((char)(NAN(param_1) * '\x03') == '\x03') {
        uVar1 = (uint)param_1 & 0x80000000;
        param_1 = (float)fzeros();
        if (uVar1 != 0) {
          param_1 = -param_1;
        }
        if ((byte)(NAN(param_2) * '\x03') < 3) goto LAB_0046e430;
LAB_0046e504:
        uVar1 = (uint)param_2 & 0x80000000;
        param_2 = (float)fzeros();
        if (uVar1 != 0) {
          param_2 = -param_2;
        }
        if (2 < (byte)(NAN(param_3) * '\x03')) {
LAB_0046e528:
          uVar1 = (uint)param_3 & 0x80000000;
          param_3 = (float)fzeros();
          if (uVar1 != 0) {
            param_3 = -param_3;
          }
        }
      }
      else {
        if ((char)(NAN(param_2) * '\x03') == '\x03') goto LAB_0046e504;
LAB_0046e430:
        if ((char)(NAN(param_3) * '\x03') == '\x03') goto LAB_0046e528;
      }
      if (2 < (byte)(NAN(fVar8) * '\x03')) {
        fVar11 = (float)fzeros();
        if (((uint)fVar8 & 0x80000000) != 0) {
          fVar11 = -fVar11;
        }
      }
    }
  }
  ppuVar3 = (undefined **)&_LCPI242_1;
  fVar5 = (param_2 * param_3 + param_1 * fVar11) * INFINITY;
  pfVar4 = &local_res7f7;
LAB_0046e370:
  *pfVar4 = fVar5;
  return ppuVar3;
}

