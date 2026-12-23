
compiler_rt_comparef_Order __cmphf2(float2 param_1,float2 param_2)

{
  compiler_rt_comparef_Order cVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c350;
  if (((0x7c00 < (ushort)ABS(param_1)) || (0x7c00 < (ushort)ABS(param_2))) ||
     (puVar2 = &DAT_14002c358, ABS(param_2) == FLOAT_UNKNOWN && ABS(param_1) == FLOAT_UNKNOWN))
  goto LAB_14001c118;
  if ((short)((ushort)param_2 & (ushort)param_1) < 0) {
    if ((short)param_1 <= (short)param_2) goto LAB_14001c10c;
  }
  else if ((short)param_2 <= (short)param_1) {
LAB_14001c10c:
    puVar2 = &DAT_14002c358;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c368;
    }
    goto LAB_14001c118;
  }
  puVar2 = &DAT_14002c360;
LAB_14001c118:
  cVar1 = (compiler_rt_comparef_Order)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    cVar1 = gt;
  }
  return cVar1;
}

