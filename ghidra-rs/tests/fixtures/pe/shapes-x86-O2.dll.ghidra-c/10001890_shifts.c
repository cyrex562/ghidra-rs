
int __cdecl shifts(int param_1,uint param_2,byte param_3)

{
                    /* 0x1890  33  shifts */
  return (param_2 >> (param_3 & 0x1f)) + param_1 * 8 + (param_1 >> (param_3 & 0x1f)) +
         (param_2 << (param_3 & 7));
}

