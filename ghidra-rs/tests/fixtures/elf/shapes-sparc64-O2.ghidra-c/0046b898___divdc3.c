
/* WARNING: Removing unreachable block (ram,0x0046b8f4) */
/* WARNING: Removing unreachable block (ram,0x0046b978) */
/* WARNING: Removing unreachable block (ram,0x0046ba00) */
/* WARNING: Removing unreachable block (ram,0x0046b898) */
/* WARNING: Removing unreachable block (ram,0x0046b9d0) */
/* WARNING: Removing unreachable block (ram,0x0046b968) */
/* WARNING: Removing unreachable block (ram,0x0046b8c0) */

double * __divdc3(double local_res7ef,double param_2,double param_3,double param_4,double param_5)

{
  uint uVar1;
  double *pdVar2;
  int iVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  char cVar8;
  double adStackX_7f7 [85];
  
  dVar4 = fmax(ABS(param_4),ABS(param_5));
  if ((ulonglong)dVar4 >> 0x34 == 0x7ff) {
    iVar3 = 0x7fffffff;
    if (0x7ff0000000000000 < (ulonglong)dVar4) {
      iVar3 = -0x80000000;
    }
LAB_0046b93c:
    if (1 < iVar3 + 0x80000001U) {
      FUN_004465d8();
      FUN_004465d8();
    }
  }
  else {
    uVar1 = (uint)((ulonglong)dVar4 >> 0x20);
    if (uVar1 >> 0x14 != 0) {
      iVar3 = (uVar1 >> 0x14) - 0x3ff;
      goto LAB_0046b93c;
    }
    if (dVar4 != 0.0) {
      __clzdi2();
      iVar3 = -0x3f3 - SUB84(dVar4,0);
      goto LAB_0046b93c;
    }
    iVar3 = -0x80000000;
  }
  dVar7 = param_4 * param_4 + param_5 * param_5;
  dVar4 = (param_2 * param_4 + param_3 * param_5) / dVar7;
  FUN_004465d8();
  dVar5 = (param_3 * param_4 - param_2 * param_5) / dVar7;
  FUN_004465d8();
  pdVar2 = adStackX_7f7;
  if (((byte)(NAN(dVar4) * '\x03') < 3) || ((byte)(NAN(dVar5) * '\x03') < 3)) goto LAB_0046bd00;
  dVar4 = (double)fzerod();
  cVar8 = (dVar7 < dVar4) + (dVar4 < dVar7) * '\x02' + (NAN(dVar7) || NAN(dVar4)) * '\x03';
  if (((cVar8 == '\x01' || cVar8 == '\x02') || cVar8 == '\x03') ||
     ((2 < (byte)(NAN(param_2) * '\x03') && (2 < (byte)(NAN(param_3) * '\x03'))))) {
    if (((ABS(param_2) != INFINITY) && (ABS(param_3) != INFINITY)) ||
       ((0x7fefffffffffffff < (ulonglong)ABS(param_4) ||
        (0x7fefffffffffffff < (ulonglong)ABS(param_5))))) {
      if ((iVar3 != 0x7fffffff) ||
         ((0x7fefffffffffffff < (ulonglong)ABS(param_2) ||
          (0x7fefffffffffffff < (ulonglong)ABS(param_3))))) goto LAB_0046bd00;
      dVar5 = dVar4;
      if (ABS(param_4) == INFINITY) {
        dVar5 = 1.0;
      }
      dVar7 = ABS(dVar5);
      if (((ulonglong)param_4 & 0x8000000000000000) != 0) {
        dVar7 = -ABS(dVar5);
      }
      dVar5 = dVar4;
      if (ABS(param_5) == INFINITY) {
        dVar5 = 1.0;
      }
      dVar6 = ABS(dVar5);
      if (((ulonglong)param_5 & 0x8000000000000000) != 0) {
        dVar6 = -ABS(dVar5);
      }
      param_3 = param_3 * dVar7 - param_2 * dVar6;
      goto LAB_0046bcf8;
    }
    dVar5 = dVar4;
    if (ABS(param_2) == INFINITY) {
      dVar5 = 1.0;
    }
    dVar7 = ABS(dVar5);
    if (((ulonglong)param_2 & 0x8000000000000000) != 0) {
      dVar7 = -ABS(dVar5);
    }
    if (ABS(param_3) == INFINITY) {
      dVar4 = 1.0;
    }
    dVar5 = ABS(dVar4);
    if (((ulonglong)param_3 & 0x8000000000000000) != 0) {
      dVar5 = -ABS(dVar4);
    }
    dVar5 = (dVar5 * param_4 - dVar7 * param_5) * INFINITY;
  }
  else {
    dVar4 = INFINITY;
    if (((ulonglong)param_4 & 0x8000000000000000) != 0) {
      dVar4 = -INFINITY;
    }
LAB_0046bcf8:
    dVar5 = param_3 * dVar4;
  }
  pdVar2 = &local_res7ef;
LAB_0046bd00:
  *pdVar2 = dVar5;
  return pdVar2;
}

