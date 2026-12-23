
int shifts(int param_1,uint param_2,uint param_3)

{
                    /* 0x15a1  33  shifts */
  return (param_2 >> (param_3 & 0xff)) + param_1 * 8 + (param_1 >> (param_3 & 0xff)) +
         (param_2 << (param_3 & 7));
}

