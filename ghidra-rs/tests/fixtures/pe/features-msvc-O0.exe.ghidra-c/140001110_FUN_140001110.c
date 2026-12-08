
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined1 * FUN_140001110(undefined1 *param_1,double *param_2,double *param_3)

{
  longlong lVar1;
  double *pdVar2;
  undefined1 *puVar3;
  double local_38;
  double local_30;
  double local_28;
  ulonglong local_20;
  
  local_20 = DAT_1400070c0 ^ (ulonglong)&local_38;
  local_38 = param_2[1] * param_3[2] - param_2[2] * param_3[1];
  local_30 = param_2[2] * *param_3 - *param_2 * param_3[2];
  local_28 = *param_2 * param_3[1] - param_2[1] * *param_3;
  pdVar2 = &local_38;
  puVar3 = param_1;
  for (lVar1 = 0x18; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar3 = *(undefined1 *)pdVar2;
    pdVar2 = (double *)((longlong)pdVar2 + 1);
    puVar3 = puVar3 + 1;
  }
  return param_1;
}

