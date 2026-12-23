
long64 __cdecl __mulodi4(long64 param_1,long64 param_2,int *param_3)

{
  *param_3 = 0;
  if ((param_1 < 0 && SBORROW8(0,param_2)) ||
     (SEXT816(param_1 * param_2) != SEXT816(param_1) * SEXT816(param_2))) {
    *param_3 = 1;
  }
  return param_1 * param_2;
}

