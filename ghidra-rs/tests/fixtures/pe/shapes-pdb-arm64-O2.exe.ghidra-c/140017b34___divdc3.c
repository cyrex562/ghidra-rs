
compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi
__divdc3(double param_1,double param_2,double param_3,double param_4)

{
  int iVar1;
  int iVar2;
  double *pdVar3;
  uint uVar4;
  double dVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  double dVar8;
  double dVar9;
  compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi cVar10;
  double dStack_40;
  double local_38;
  
  dVar8 = ABS(param_3);
  if ((ulonglong)dVar8 >> 0x34 == 0x7ff) {
    iVar1 = -0x80000000;
    if ((ulonglong)dVar8 < 0x7ff0000000000001) {
      iVar1 = 0x7fffffff;
    }
    if (1 < iVar1 + 0x80000001U) goto LAB_140017bd0;
LAB_140017bb4:
    iVar2 = 0;
  }
  else {
    uVar4 = (uint)((ulonglong)dVar8 >> 0x34);
    if (uVar4 == 0) {
      if (dVar8 != 0.0) {
        iVar1 = -(int)LZCOUNT(dVar8) + -0x3f3;
        uVar4 = -(int)LZCOUNT(dVar8) + 0x7ffffc0e;
        goto joined_r0x000140017bcc;
      }
      iVar1 = -0x80000000;
      iVar2 = 0;
    }
    else {
      iVar1 = uVar4 - 0x3ff;
      uVar4 = uVar4 + 0x7ffffc02;
joined_r0x000140017bcc:
      if (uVar4 < 2) goto LAB_140017bb4;
LAB_140017bd0:
      param_3 = ldexp__func_35(param_3,-iVar1);
      param_4 = ldexp__func_35(param_4,-iVar1);
      iVar2 = iVar1;
    }
  }
  dVar9 = param_3 * param_3 + param_4 * param_4;
  dVar8 = ldexp__func_35((param_1 * param_3 + param_2 * param_4) / dVar9,-iVar2);
  dVar5 = ldexp__func_35((param_2 * param_3 - param_1 * param_4) / dVar9,-iVar2);
  pdVar3 = &local_38;
  if ((NAN(dVar8)) && (pdVar3 = &local_38, NAN(dVar5))) {
    if ((dVar9 != 0.0) || ((NAN(param_1) && (NAN(param_2))))) {
      if ((((longlong)param_1 * -2 == 0x20000000000000) ||
          ((longlong)param_2 * -2 == 0x20000000000000)) &&
         ((((ulonglong)param_3 >> 0x34 & 0x7ff) < 0x7ff &&
          (((ulonglong)param_4 >> 0x34 & 0x7ff) < 0x7ff)))) {
        uVar7 = 0x3ff0000000000000;
        if ((longlong)param_1 * -2 != 0x20000000000000) {
          uVar7 = 0;
        }
        uVar6 = 0x3ff0000000000000;
        if ((longlong)param_2 * -2 != 0x20000000000000) {
          uVar6 = 0;
        }
        dVar5 = (double)(uVar6 ^ (ulonglong)param_2 & 0x8007ffffffffffff);
        dVar9 = (double)((ulonglong)param_1 ^ ((ulonglong)param_1 ^ uVar7) & 0x7ff8000000000000);
        dVar8 = (dVar9 * param_3 - dVar5 * param_4) * INFINITY;
        dVar5 = (dVar5 * param_3 - dVar9 * param_4) * INFINITY;
      }
      else {
        pdVar3 = &local_38;
        if ((iVar1 != 0x7fffffff) ||
           ((0x7fe < (ulonglong)ABS(param_1) >> 0x34 || (0x7fe < (ulonglong)ABS(param_2) >> 0x34))))
        goto LAB_140017e0c;
        uVar7 = 0x3ff0000000000000;
        if ((longlong)param_3 * -2 != 0x20000000000000) {
          uVar7 = 0;
        }
        uVar6 = 0x3ff0000000000000;
        if ((longlong)param_4 * -2 != 0x20000000000000) {
          uVar6 = 0;
        }
        dVar9 = (double)(uVar7 ^ (ulonglong)param_3 & 0x8007ffffffffffff);
        dVar5 = (double)((ulonglong)param_4 ^ ((ulonglong)param_4 ^ uVar6) & 0x7ff8000000000000);
        dVar8 = (param_1 * dVar9 + param_2 * dVar5) * 0.0;
        dVar5 = (param_2 * dVar9 - param_1 * dVar5) * 0.0;
      }
    }
    else {
      dVar5 = (double)((ulonglong)param_3 & 0x8007ffffffffffff ^ 0x7ff0000000000000);
      dVar8 = param_1 * dVar5;
      dVar5 = param_2 * dVar5;
    }
    pdVar3 = &dStack_40;
  }
LAB_140017e0c:
  *pdVar3 = dVar5;
  cVar10.imag = dVar5;
  cVar10.real = dVar8;
  return cVar10;
}

