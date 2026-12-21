
int mul64(int param_1,uint param_2,int param_3,uint param_4)

{
  return (int)((ulonglong)param_4 * (ulonglong)param_2 >> 0x20) + param_4 * param_1 +
         param_3 * param_2;
}

