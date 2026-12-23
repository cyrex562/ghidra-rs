
compiler_rt_comparef_Order __gedf2(double param_1,double param_2)

{
  compiler_rt_comparef_Order cVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c350;
  if (((0x7ff0000000000000 < (ulonglong)ABS(param_1)) ||
      (0x7ff0000000000000 < (ulonglong)ABS(param_2))) ||
     (puVar2 = &DAT_14002c358, ABS(param_2) == 0.0 && ABS(param_1) == 0.0)) goto LAB_14001c538;
  if ((longlong)((ulonglong)param_2 & (ulonglong)param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14001c52c;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14001c52c:
    puVar2 = &DAT_14002c358;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c368;
    }
    goto LAB_14001c538;
  }
  puVar2 = &DAT_14002c360;
LAB_14001c538:
  cVar1 = (compiler_rt_comparef_Order)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    cVar1 = lt;
  }
  return cVar1;
}

