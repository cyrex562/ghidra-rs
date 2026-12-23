
double add_f64(double param_1,double param_2)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  ulonglong uVar5;
  double dVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  
  dVar4 = ABS(param_1);
  dVar6 = ABS(param_2);
  if (((longlong)dVar4 + 0x8010000000000000U < 0x8010000000000001) ||
     ((longlong)dVar6 + 0x8010000000000000U < 0x8010000000000001)) {
    if (0x7ff0000000000000 < (ulonglong)dVar4) {
      return (double)((ulonglong)param_1 | 0x8000000000000);
    }
    if (0x7ff0000000000000 < (ulonglong)dVar6) {
      return (double)((ulonglong)param_2 | 0x8000000000000);
    }
    if (dVar4 == INFINITY) {
      dVar4 = NAN;
      if (((ulonglong)param_2 ^ (ulonglong)param_1) != 0x8000000000000000) {
        dVar4 = param_1;
      }
      return dVar4;
    }
    if (dVar6 == INFINITY) {
      return param_2;
    }
    if (dVar4 == 0.0) {
      if (dVar6 == 0.0) {
        return (double)((ulonglong)param_2 & (ulonglong)param_1);
      }
      return param_2;
    }
    if (dVar6 == 0.0) {
      return param_1;
    }
  }
  dVar2 = param_1;
  dVar3 = param_2;
  if ((ulonglong)dVar6 <= (ulonglong)dVar4) {
    dVar2 = param_2;
    dVar3 = param_1;
  }
  uVar5 = (ulonglong)dVar3 >> 0x34 & 0x7ff;
  uVar9 = (uint)((ulonglong)dVar2 >> 0x34) & 0x7ff;
  uVar7 = (ulonglong)dVar3 & 0xfffffffffffff;
  uVar8 = (ulonglong)dVar2 & 0xfffffffffffff;
  if ((int)uVar5 == 0) {
    uVar1 = (int)LZCOUNT(uVar7) + 0x75;
    uVar7 = uVar7 << ((ulonglong)uVar1 & 0x3f);
    uVar5 = (ulonglong)(1 - (uVar1 & 0x7f));
    if (uVar9 != 0) goto LAB_14001bbc8;
LAB_14001bc54:
    uVar1 = (int)LZCOUNT(uVar8) + 0x75;
    uVar7 = uVar7 << 3;
    uVar9 = (int)uVar5 - (1 - (uVar1 & 0x7f));
    uVar8 = (uVar8 << ((ulonglong)uVar1 & 0x3f)) << 3 | 0x80000000000000;
    if (uVar9 == 0) goto joined_r0x00014001bcac;
LAB_14001bc84:
    if (uVar9 < 0x40) {
      uVar8 = uVar8 >> ((ulonglong)uVar9 & 0x3f) |
              (ulonglong)(uVar8 << ((ulonglong)-uVar9 & 0x3f) != 0);
      goto joined_r0x00014001bcac;
    }
    uVar8 = 1;
    uVar7 = uVar7 | 0x80000000000000;
    if (-1 < (longlong)((ulonglong)param_2 ^ (ulonglong)param_1)) goto LAB_14001bbec;
LAB_14001bcb0:
    uVar7 = uVar7 - uVar8;
    if (uVar7 == 0) {
      return 0.0;
    }
    if (uVar7 >> 0x37 == 0) {
      uVar9 = (int)LZCOUNT(uVar7) - 8;
      uVar7 = uVar7 << ((ulonglong)uVar9 & 0x3f);
      uVar5 = (ulonglong)((int)uVar5 - uVar9);
      goto LAB_14001bce8;
    }
  }
  else {
    if (uVar9 == 0) goto LAB_14001bc54;
LAB_14001bbc8:
    uVar7 = uVar7 << 3;
    uVar9 = (int)uVar5 - uVar9;
    uVar8 = uVar8 << 3 | 0x80000000000000;
    if (uVar9 != 0) goto LAB_14001bc84;
joined_r0x00014001bcac:
    uVar7 = uVar7 | 0x80000000000000;
    if ((longlong)((ulonglong)param_2 ^ (ulonglong)param_1) < 0) goto LAB_14001bcb0;
LAB_14001bbec:
    uVar7 = uVar8 + uVar7;
    if ((uVar7 >> 0x38 & 1) != 0) {
      uVar5 = (ulonglong)((int)uVar5 + 1);
      uVar7 = uVar8 & 1 | uVar7 >> 1;
    }
  }
  if (0x7fe < (int)uVar5) {
    return (double)((ulonglong)dVar3 & 0x8000000000000000 | 0x7ff0000000000000);
  }
LAB_14001bce8:
  if ((int)uVar5 < 1) {
    dVar4 = (double)(uVar7 >> ((ulonglong)(4 - (int)uVar5) & 0x3f) |
                    (ulonglong)dVar3 & 0x8000000000000000);
  }
  else {
    uVar5 = uVar7 >> 3 & 0xfffffffffffff | uVar5 << 0x34 | (ulonglong)dVar3 & 0x8000000000000000;
    if (4 < (uVar7 & 7)) {
      uVar5 = uVar5 + 1;
    }
    uVar8 = uVar5 & 1;
    if ((uVar7 & 7) != 4) {
      uVar8 = 0;
    }
    dVar4 = (double)(uVar8 + uVar5);
  }
  return dVar4;
}

