
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

int * __cdecl
FUN_00401460(int *param_1,uint param_2,int param_3,uint param_4,int param_5,uint param_6,int param_7
            ,uint param_8,int param_9)

{
  *param_1 = param_2 + param_6;
  param_1[1] = param_3 + param_7 + (uint)CARRY4(param_2,param_6);
  param_1[2] = param_4 + param_8;
  param_1[3] = param_5 + param_9 + (uint)CARRY4(param_4,param_8);
  return param_1;
}

