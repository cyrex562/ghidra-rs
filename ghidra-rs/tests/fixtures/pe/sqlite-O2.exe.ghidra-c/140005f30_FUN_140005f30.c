
longlong FUN_140005f30(int param_1,longlong param_2,undefined1 (*param_3) [16],double param_4)

{
  double local_res20;
  longlong local_30;
  longlong local_28;
  int local_20;
  ulonglong local_1c;
  undefined2 local_14;
  
  if (0 < param_1) {
    local_30 = 0;
    local_1c = 0;
    local_14 = 0;
    local_res20 = param_4;
    local_28 = param_2;
    local_20 = param_1;
    FUN_140002f60(&local_30,param_3,&local_res20);
    *(undefined1 *)(param_2 + (local_1c >> 0x20)) = 0;
  }
  return param_2;
}

