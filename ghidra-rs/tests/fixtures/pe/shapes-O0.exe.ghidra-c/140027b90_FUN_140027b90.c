
void FUN_140027b90(longlong param_1,longlong param_2,undefined4 *param_3)

{
  *param_3 = 0;
  if ((param_1 < 0 && SBORROW8(0,param_2)) ||
     (SEXT816(param_1 * param_2) != SEXT816(param_1) * SEXT816(param_2))) {
    *param_3 = 1;
  }
  return;
}

