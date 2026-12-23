
int shifts(int param_1,uint param_2,uint param_3)

{
                    /* 0x16cc  33  shifts */
  return (param_2 >> (ulonglong)(param_3 & 0x1f)) + param_1 * 8 +
         (param_1 >> (param_3 & 0x1f)) + (param_2 << (ulonglong)(param_3 & 7));
}

