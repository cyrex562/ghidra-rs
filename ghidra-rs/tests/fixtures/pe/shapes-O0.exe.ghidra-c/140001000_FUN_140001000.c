
int FUN_140001000(undefined8 param_1,undefined8 param_2)

{
  int local_18;
  int iStack_14;
  int local_10;
  int iStack_c;
  
  local_10 = (int)param_1;
  local_18 = (int)param_2;
  iStack_c = (int)((ulonglong)param_1 >> 0x20);
  iStack_14 = (int)((ulonglong)param_2 >> 0x20);
  return (local_10 - local_18) * (local_10 - local_18) +
         (iStack_c - iStack_14) * (iStack_c - iStack_14);
}

