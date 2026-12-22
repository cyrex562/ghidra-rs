
long shifts(int param_1,uint param_2,uint param_3)

{
  return (long)(int)((param_2 >> (param_3 & 0x3f)) + param_1 * 8 + (param_1 >> (param_3 & 0x3f)) +
                    (param_2 << (param_3 & 7)));
}

