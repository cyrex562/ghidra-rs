
int gcd_tail(int param_1,int param_2,int param_3)

{
  int extraout_r1;
  
  if (param_2 != 0) {
    do {
      param_1 = param_2;
      __aeabi_idivmod();
      param_3 = param_3 + 1;
      param_2 = extraout_r1;
    } while (extraout_r1 != 0);
  }
  g_depth = param_3;
  return param_1;
}

