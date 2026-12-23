
int round_trip(double param_1)

{
  float fVar1;
  int local_14;
  
  fVar1 = (float)param_1;
  local_14 = (int)(longlong)ROUND(fVar1);
  return (int)(fVar1 + fVar1) +
         ((int)(param_1 - 2147483648.0) & (int)param_1 >> 0x1f | (int)param_1) + local_14;
}

