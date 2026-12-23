
undefined8 FUN_00401532(uint param_1,int param_2,uint param_3,int param_4)

{
  return CONCAT44(param_4 * param_1 +
                  param_3 * param_2 + (int)((ulonglong)param_3 * (ulonglong)param_1 >> 0x20),
                  (int)((ulonglong)param_3 * (ulonglong)param_1));
}

