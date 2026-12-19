
undefined8 mul64(uint param_1,int param_2,uint param_3,int param_4)

{
  return CONCAT44((int)((ulonglong)param_1 * (ulonglong)param_3 >> 0x20) + param_1 * param_4 +
                  param_2 * param_3,(int)((ulonglong)param_1 * (ulonglong)param_3));
}

