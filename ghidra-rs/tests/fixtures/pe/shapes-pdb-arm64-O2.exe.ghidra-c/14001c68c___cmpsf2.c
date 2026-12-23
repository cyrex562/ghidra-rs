
compiler_rt_comparef_Order __cmpsf2(float param_1,float param_2)

{
  compiler_rt_comparef_Order cVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c350;
  if (((0x7f800000 < (uint)ABS(param_1)) || (0x7f800000 < (uint)ABS(param_2))) ||
     (puVar2 = &DAT_14002c358, ABS(param_2) == 0.0 && ABS(param_1) == 0.0)) goto LAB_14001c700;
  if ((int)((uint)param_2 & (uint)param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14001c6f4;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14001c6f4:
    puVar2 = &DAT_14002c358;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c368;
    }
    goto LAB_14001c700;
  }
  puVar2 = &DAT_14002c360;
LAB_14001c700:
  cVar1 = (compiler_rt_comparef_Order)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    cVar1 = gt;
  }
  return cVar1;
}

