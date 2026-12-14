
undefined8 mul64(uint param_1,int param_2,uint param_3,int param_4)

{
  undefined4 local_20;
  
  local_20 = (undefined4)((ulonglong)param_1 * (ulonglong)param_3);
  return CONCAT44((int)((ulonglong)param_1 * (ulonglong)param_3 >> 0x20) + param_1 * param_4 +
                  param_2 * param_3,local_20);
}

