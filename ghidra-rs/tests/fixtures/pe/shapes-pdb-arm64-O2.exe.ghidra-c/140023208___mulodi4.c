
long64 __mulodi4(long64 param_1,long64 param_2,int *param_3)

{
  *param_3 = 0;
  if (((param_1 < 0) && (param_2 == -0x8000000000000000)) ||
     (SUB168(SEXT816(param_1) * SEXT816(param_2),8) != param_1 * param_2 >> 0x3f)) {
    *param_3 = 1;
  }
  return param_1 * param_2;
}

