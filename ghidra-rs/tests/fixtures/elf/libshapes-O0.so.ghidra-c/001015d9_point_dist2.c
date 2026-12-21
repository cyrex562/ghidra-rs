
int point_dist2(undefined8 param_1,undefined8 param_2)

{
  int local_28;
  int iStack_24;
  int local_20;
  int iStack_1c;
  
  local_20 = (int)param_1;
  local_28 = (int)param_2;
  iStack_1c = (int)((ulong)param_1 >> 0x20);
  iStack_24 = (int)((ulong)param_2 >> 0x20);
  return (iStack_1c - iStack_24) * (iStack_1c - iStack_24) +
         (local_20 - local_28) * (local_20 - local_28);
}

