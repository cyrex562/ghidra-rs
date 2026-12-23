
double __cdecl exp2(double param_1)

{
  int iVar1;
  double dVar2;
  undefined4 in_stack_ffffffd0;
  float in_stack_ffffffd4;
  int in_stack_ffffffd8;
  int local_18;
  uint uStack_c;
  
  if (NAN(param_1)) {
    return NAN;
  }
  uStack_c = (uint)((ulonglong)param_1 >> 0x20);
  uStack_c = uStack_c & 0x7fffffff;
  if (uStack_c < 0x408ff000) {
    if (uStack_c < 0x3c900000) {
      return param_1 + 1.0;
    }
    goto LAB_0041df6f;
  }
  if (-1 < (longlong)param_1 && 0x408fffff < uStack_c) {
    return param_1 * 8.98846567431158e+307;
  }
  if (0x7fefffff < uStack_c) {
    return -1.0 / param_1;
  }
  if (-1 < (longlong)param_1) goto LAB_0041df6f;
  if (param_1 <= -1075.0) {
LAB_0041df4f:
    in_stack_ffffffd4 = (float)(-1.401298464324817e-45 / param_1);
  }
  else {
    dVar2 = param_1 + -4503599627370496.0 + 4503599627370496.0;
    if ((dVar2 != param_1) || (NAN(dVar2) || NAN(param_1))) goto LAB_0041df4f;
  }
  if (param_1 <= -1075.0) {
    return 0.0;
  }
LAB_0041df6f:
  local_18 = SUB84(param_1 + 26388279066624.0,0);
  iVar1 = (local_18 + 0x80U & 0xff) * 0x10;
  dVar2 = (param_1 - (param_1 + 26388279066624.0 + -26388279066624.0)) -
          *(double *)(&DAT_0043e418 + iVar1);
  dVar2 = ((((dVar2 * 0.0013333559164630223 + 0.009618129842126066) * dVar2 + 0.0555041086648214) *
            dVar2 + 0.2402265069591) * dVar2 + 0.6931471805599453) *
          *(double *)(&DAT_0043e410 + iVar1) * dVar2 + *(double *)(&DAT_0043e410 + iVar1);
  ldexp__func_38((double)CONCAT44(in_stack_ffffffd4,in_stack_ffffffd0),in_stack_ffffffd8);
  return dVar2;
}

