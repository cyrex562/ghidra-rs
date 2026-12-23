
longlong FUN_1002b10e(uint param_1,uint param_2,uint param_3)

{
  if (0x1f < (int)param_3) {
    return (ulonglong)(param_1 << (param_3 & 0x1f)) << 0x20;
  }
  if (param_3 != 0) {
    param_2 = param_2 << (param_3 & 0xff) | param_1 >> (-param_3 & 0x1f);
    param_1 = param_1 << (param_3 & 0xff);
  }
  return CONCAT44(param_2,param_1);
}

