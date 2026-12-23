
longdouble mix_conv(int param_1,uint param_2,longlong param_3,float param_4,double param_5)

{
  return (longdouble)
         (((double)param_4 +
          ((double)((ulonglong)param_2 | 0x4330000000000000) - 4503599627370496.0) + (double)param_1
          + (double)param_3) - (double)(float)param_5);
}

