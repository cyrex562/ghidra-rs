
int mul64(int param_1,uint param_2,int param_3,uint param_4)

{
  return (int)((ulonglong)param_2 * (ulonglong)param_4 >> 0x20) + param_2 * param_3 +
         param_1 * param_4;
}

