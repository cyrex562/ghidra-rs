
int _point_dist2(undefined8 param_1,undefined8 param_2)

{
  int local_10;
  int iStack_c;
  int local_8;
  int iStack_4;
  
  local_8 = (int)param_1;
  local_10 = (int)param_2;
  iStack_4 = (int)((ulong)param_1 >> 0x20);
  iStack_c = (int)((ulong)param_2 >> 0x20);
  return (local_8 - local_10) * (local_8 - local_10) + (iStack_4 - iStack_c) * (iStack_4 - iStack_c)
  ;
}

