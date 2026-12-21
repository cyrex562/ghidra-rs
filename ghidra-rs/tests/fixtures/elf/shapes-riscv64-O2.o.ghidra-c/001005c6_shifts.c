
long shifts(int param_1,uint param_2,ulong param_3)

{
  return (long)(int)(param_1 * 8 + (param_2 >> (param_3 & 0x1f)) + (param_1 >> (param_3 & 0x1f)) +
                    (param_2 << (param_3 & 7)));
}

