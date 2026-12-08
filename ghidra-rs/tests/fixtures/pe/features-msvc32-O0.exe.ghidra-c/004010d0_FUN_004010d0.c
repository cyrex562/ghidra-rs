
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

double * __cdecl
FUN_004010d0(double *param_1,double param_2,double param_3,double param_4,double param_5,
            double param_6,double param_7)

{
  *param_1 = param_3 * param_7 - param_4 * param_6;
  param_1[1] = param_4 * param_5 - param_2 * param_7;
  param_1[2] = param_2 * param_6 - param_3 * param_5;
  return param_1;
}

