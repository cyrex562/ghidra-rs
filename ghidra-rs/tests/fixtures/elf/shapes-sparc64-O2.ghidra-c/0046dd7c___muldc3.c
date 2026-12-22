
/* WARNING: Removing unreachable block (ram,0x0046dd7c) */
/* WARNING: Removing unreachable block (ram,0x0046df9c) */

undefined **
__muldc3(double local_res7ef,double param_2,double param_3,double param_4,double param_5)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined **ppuVar5;
  double *pdVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  double dVar14;
  double adStackX_7f7 [85];
  
  ppuVar5 = &_GLOBAL_OFFSET_TABLE_;
  dVar12 = param_2 * param_4;
  dVar11 = param_3 * param_5;
  dVar10 = param_2 * param_5;
  dVar9 = param_3 * param_4;
  dVar8 = dVar9 + dVar10;
  pdVar6 = adStackX_7f7;
  if (((byte)(NAN(dVar12 - dVar11) * '\x03') < 3) || ((byte)(NAN(dVar8) * '\x03') < 3))
  goto LAB_0046df90;
  dVar13 = (double)fzerod();
  dVar14 = 1.0;
  dVar7 = param_5;
  if ((ABS(param_2) == INFINITY) || (dVar14 = dVar13, ABS(param_3) == INFINITY)) {
    uVar2 = (ulonglong)param_2 & 0x8000000000000000;
    if (ABS(param_3) == INFINITY) {
      dVar13 = 1.0;
    }
    uVar3 = (ulonglong)param_3 & 0x8000000000000000;
    if ((char)(NAN(param_4) * '\x03') == '\x03') {
      uVar4 = (ulonglong)param_4 & 0x8000000000000000;
      param_4 = (double)fzerod();
      if (uVar4 != 0) {
        param_4 = -param_4;
      }
    }
    param_2 = ABS(dVar14);
    if (uVar2 != 0) {
      param_2 = -ABS(dVar14);
    }
    param_3 = ABS(dVar13);
    if (uVar3 != 0) {
      param_3 = -ABS(dVar13);
    }
    bVar1 = true;
    if (2 < (byte)(NAN(param_5) * '\x03')) {
      dVar7 = (double)fzerod();
      if (((ulonglong)param_5 & 0x8000000000000000) != 0) {
        dVar7 = -dVar7;
      }
    }
  }
  else {
    bVar1 = false;
  }
  dVar13 = 1.0;
  if (ABS(param_4) == INFINITY) {
LAB_0046def8:
    uVar2 = (ulonglong)param_4 & 0x8000000000000000;
    param_4 = ABS(dVar13);
    dVar8 = (double)fzerod();
    dVar13 = dVar8;
    if (ABS(dVar7) == INFINITY) {
      dVar13 = 1.0;
    }
    dVar13 = ABS(dVar13);
    if ((char)(NAN(param_2) * '\x03') == '\x03') {
      uVar3 = (ulonglong)param_2 & 0x8000000000000000;
      param_2 = dVar8;
      if (uVar3 != 0) {
        param_2 = -dVar8;
      }
      if (uVar2 != 0) {
        param_4 = -param_4;
      }
      if (((ulonglong)dVar7 & 0x8000000000000000) != 0) {
        dVar13 = -dVar13;
      }
      if (2 < (byte)(NAN(param_3) * '\x03')) goto LAB_0046e0d4;
    }
    else {
      if (uVar2 != 0) {
        param_4 = -param_4;
      }
      if (((ulonglong)dVar7 & 0x8000000000000000) != 0) {
        dVar13 = -dVar13;
      }
      if ((char)(NAN(param_3) * '\x03') == '\x03') {
LAB_0046e0d4:
        uVar2 = (ulonglong)param_3 & 0x8000000000000000;
        param_3 = dVar8;
        if (uVar2 != 0) {
          param_3 = -dVar8;
        }
      }
    }
  }
  else {
    if (ABS(dVar7) == INFINITY) {
      dVar13 = (double)fzerod();
      goto LAB_0046def8;
    }
    dVar13 = dVar7;
    if (!bVar1) {
      if ((((ABS(dVar9) != INFINITY) && (ABS(dVar10) != INFINITY)) && (ABS(dVar12) != INFINITY)) &&
         (ABS(dVar11) != INFINITY)) goto LAB_0046df90;
      if ((char)(NAN(param_2) * '\x03') == '\x03') {
        uVar2 = (ulonglong)param_2 & 0x8000000000000000;
        param_2 = (double)fzerod();
        if (uVar2 != 0) {
          param_2 = -param_2;
        }
        if ((byte)(NAN(param_3) * '\x03') < 3) goto LAB_0046e04c;
LAB_0046e124:
        uVar2 = (ulonglong)param_3 & 0x8000000000000000;
        param_3 = (double)fzerod();
        if (uVar2 != 0) {
          param_3 = -param_3;
        }
        if (2 < (byte)(NAN(param_4) * '\x03')) {
LAB_0046e154:
          uVar2 = (ulonglong)param_4 & 0x8000000000000000;
          param_4 = (double)fzerod();
          if (uVar2 != 0) {
            param_4 = -param_4;
          }
        }
      }
      else {
        if ((char)(NAN(param_3) * '\x03') == '\x03') goto LAB_0046e124;
LAB_0046e04c:
        if ((char)(NAN(param_4) * '\x03') == '\x03') goto LAB_0046e154;
      }
      if (2 < (byte)(NAN(dVar7) * '\x03')) {
        dVar13 = (double)fzerod();
        if (((ulonglong)dVar7 & 0x8000000000000000) != 0) {
          dVar13 = -dVar13;
        }
      }
    }
  }
  ppuVar5 = (undefined **)&_LCPI241_1;
  dVar8 = (param_3 * param_4 + param_2 * dVar13) * INFINITY;
  pdVar6 = &local_res7ef;
LAB_0046df90:
  *pdVar6 = dVar8;
  return ppuVar5;
}

