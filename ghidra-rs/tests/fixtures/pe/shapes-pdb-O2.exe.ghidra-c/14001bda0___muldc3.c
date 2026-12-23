
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 __cdecl
__muldc3(compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *param_1,double param_2,
        double param_3,double param_4,double param_5)

{
  ulonglong uVar1;
  undefined1 auVar2 [16];
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  bool bVar7;
  double *pdVar8;
  int iVar9;
  double dVar10;
  double dVar11;
  ulonglong uVar12;
  uint uVar13;
  double local_88;
  double local_80 [15];
  
  dVar5 = param_3 * param_4;
  dVar6 = param_2 * param_5;
  dVar3 = param_4 * param_2;
  dVar4 = param_5 * param_3;
  dVar10 = dVar3 - dVar4;
  dVar11 = dVar6 + dVar5;
  pdVar8 = &local_88;
  if ((NAN(dVar10)) && (NAN(dVar11))) {
    uVar12 = 0x3ff0000000000000;
    uVar13 = 0x3ff00000;
    uVar1 = (ulonglong)DAT_14002cad0;
    if ((ABS(param_2) == INFINITY) || (uVar13 = 0, ABS(param_3) == INFINITY)) {
      param_2 = (double)((ulonglong)(uVar13 & DAT_14002cad0._4_4_) << 0x20 |
                        (ulonglong)param_2 & 0x8000000000000000);
      if (ABS(param_3) != INFINITY) {
        uVar12 = 0;
      }
      param_3 = (double)(~uVar1 & (ulonglong)param_3 | uVar12 & uVar1);
      param_4 = (double)(~-(ulonglong)NAN(param_4) & (ulonglong)param_4 |
                        -(ulonglong)NAN(param_4) & (ulonglong)param_4 & 0x8000000000000000);
      bVar7 = true;
      if (NAN(param_5)) {
        param_5 = (double)((ulonglong)param_5 & 0x8000000000000000);
      }
    }
    else {
      bVar7 = false;
    }
    uVar12 = 0x3ff0000000000000;
    uVar13 = 0x3ff00000;
    if ((ABS(param_4) == INFINITY) || (uVar13 = 0, ABS(param_5) == INFINITY)) {
      param_4 = (double)((ulonglong)(uVar13 & DAT_14002cad0._4_4_) << 0x20 |
                        (ulonglong)param_4 & 0x8000000000000000);
      if (ABS(param_5) != INFINITY) {
        uVar12 = 0;
      }
      param_5 = (double)(~uVar1 & (ulonglong)param_5 | uVar12 & uVar1);
      param_2 = (double)(~-(ulonglong)NAN(param_2) & (ulonglong)param_2 |
                        -(ulonglong)NAN(param_2) & (ulonglong)param_2 & 0x8000000000000000);
      if (NAN(param_3)) {
        param_3 = (double)((ulonglong)param_3 & 0x8000000000000000);
      }
    }
    else if (!bVar7) {
      auVar2._4_4_ = -(uint)(ABS(dVar4) == INFINITY);
      auVar2._0_4_ = -(uint)(ABS(dVar3) == INFINITY);
      auVar2._8_4_ = -(uint)(ABS(dVar5) == INFINITY);
      auVar2._12_4_ = -(uint)(ABS(dVar6) == INFINITY);
      iVar9 = movmskps(0xffffffff,auVar2);
      if (iVar9 == 0) goto LAB_14001bfe0;
      param_2 = (double)(~-(ulonglong)NAN(param_2) & (ulonglong)param_2 |
                        -(ulonglong)NAN(param_2) & (ulonglong)param_2 & 0x8000000000000000);
      param_3 = (double)(~-(ulonglong)NAN(param_3) & (ulonglong)param_3 |
                        -(ulonglong)NAN(param_3) & (ulonglong)param_3 & 0x8000000000000000);
      param_4 = (double)(~-(ulonglong)NAN(param_4) & (ulonglong)param_4 |
                        -(ulonglong)NAN(param_4) & (ulonglong)param_4 & 0x8000000000000000);
      if (NAN(param_5)) {
        param_5 = (double)((ulonglong)param_5 & 0x8000000000000000);
      }
    }
    dVar10 = (param_2 * param_4 - param_3 * param_5) * INFINITY;
    dVar11 = (param_3 * param_4 + param_2 * param_5) * INFINITY;
    pdVar8 = local_80;
  }
LAB_14001bfe0:
  *pdVar8 = dVar11;
  param_1->real = dVar10;
  param_1->imag = dVar11;
  return (char)param_1;
}

