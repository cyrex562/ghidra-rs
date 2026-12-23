
undefined8 FUN_0042ab0c(uint param_1,int param_2,uint param_3)

{
  if (0x1f < (int)param_3) {
    return CONCAT44(param_2 >> 0x1f,param_2 >> (param_3 & 0x1f));
  }
  if (param_3 != 0) {
    param_1 = param_1 >> (param_3 & 0xff) | param_2 << (-param_3 & 0x1f);
    param_2 = param_2 >> (param_3 & 0xff);
  }
  return CONCAT44(param_2,param_1);
}

