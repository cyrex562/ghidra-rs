
compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi
__muldc3(double param_1,double param_2,double param_3,double param_4)

{
  bool bVar1;
  double *pdVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi cVar14;
  double dStack_20;
  double local_18;
  
  pdVar2 = &dStack_20;
  dVar10 = param_2 * param_4;
  dVar11 = param_1 * param_3;
  dVar9 = param_1 * param_4;
  dVar8 = param_2 * param_3;
  dVar6 = dVar11 - dVar10;
  dVar7 = dVar8 + dVar9;
  bVar1 = false;
  if ((NAN(dVar6)) && (bVar1 = true, !NAN(dVar7))) {
    bVar1 = false;
  }
  if (!bVar1) {
LAB_140018e78:
    pdVar2 = &local_18;
    goto LAB_140018f94;
  }
  uVar13 = 0x3ff0000000000000;
  if (((longlong)param_1 * -2 == 0x20000000000000) ||
     (uVar13 = 0, (longlong)param_2 * -2 == 0x20000000000000)) {
    uVar12 = 0x3ff0000000000000;
    if ((longlong)param_2 * -2 != 0x20000000000000) {
      uVar12 = 0;
    }
    param_1 = (double)((ulonglong)param_1 ^ ((ulonglong)param_1 ^ uVar13) & 0x7ff8000000000000);
    param_2 = (double)((ulonglong)param_2 ^ ((ulonglong)param_2 ^ uVar12) & 0x7ff8000000000000);
    dVar5 = (double)((ulonglong)param_3 ^ (ulonglong)param_3 & 0x7ff8000000000000);
    if (!NAN(param_3)) {
      dVar5 = param_3;
    }
    if (NAN(param_4)) {
      param_4 = (double)((ulonglong)param_4 ^ (ulonglong)param_4 & 0x7ff8000000000000);
    }
    bVar1 = true;
    uVar13 = 0x3ff0000000000000;
    param_3 = dVar5;
    dVar4 = param_2;
    if ((longlong)dVar5 * -2 != 0x20000000000000) goto LAB_140018f1c;
LAB_140018f2c:
    uVar12 = 0x3ff0000000000000;
    if ((longlong)param_4 * -2 != 0x20000000000000) {
      uVar12 = 0;
    }
    dVar5 = (double)((ulonglong)dVar5 ^ ((ulonglong)dVar5 ^ uVar13) & 0x7ff8000000000000);
    param_4 = (double)((ulonglong)param_4 ^ ((ulonglong)param_4 ^ uVar12) & 0x7ff8000000000000);
    dVar3 = (double)((ulonglong)param_1 ^ (ulonglong)param_1 & 0x7ff8000000000000);
    if (!NAN(param_1)) {
      dVar3 = param_1;
    }
    if (NAN(param_2)) {
      param_2 = (double)((ulonglong)param_2 & 0x8007ffffffffffff);
    }
  }
  else {
    bVar1 = false;
    uVar13 = 0x3ff0000000000000;
    dVar5 = param_3;
    dVar4 = param_2;
    if ((longlong)param_3 * -2 == 0x20000000000000) goto LAB_140018f2c;
LAB_140018f1c:
    uVar13 = 0;
    dVar5 = param_3;
    param_2 = dVar4;
    if ((longlong)param_4 * -2 == 0x20000000000000) goto LAB_140018f2c;
    dVar3 = param_1;
    if (!bVar1) {
      if (((((longlong)dVar8 * -2 != 0x20000000000000) && ((longlong)dVar9 * -2 != 0x20000000000000)
           ) && ((longlong)dVar11 * -2 != 0x20000000000000)) &&
         ((longlong)dVar10 * -2 != 0x20000000000000)) goto LAB_140018e78;
      dVar3 = (double)((ulonglong)param_1 ^ (ulonglong)param_1 & 0x7ff8000000000000);
      if (!NAN(param_1)) {
        dVar3 = param_1;
      }
      param_2 = (double)((ulonglong)dVar4 ^ (ulonglong)dVar4 & 0x7ff8000000000000);
      if (!NAN(dVar4)) {
        param_2 = dVar4;
      }
      dVar5 = (double)((ulonglong)param_3 ^ (ulonglong)param_3 & 0x7ff8000000000000);
      if (!NAN(param_3)) {
        dVar5 = param_3;
      }
      if (NAN(param_4)) {
        param_4 = (double)((ulonglong)param_4 ^ (ulonglong)param_4 & 0x7ff8000000000000);
      }
    }
  }
  dVar6 = (dVar3 * dVar5 - param_2 * param_4) * INFINITY;
  dVar7 = (param_2 * dVar5 + dVar3 * param_4) * INFINITY;
LAB_140018f94:
  *pdVar2 = dVar7;
  cVar14.imag = dVar7;
  cVar14.real = dVar6;
  return cVar14;
}

