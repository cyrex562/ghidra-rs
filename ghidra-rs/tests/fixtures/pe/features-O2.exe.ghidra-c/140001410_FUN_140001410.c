
longlong * FUN_140001410(longlong *param_1,longlong *param_2,longlong *param_3)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = param_2[1];
  lVar2 = param_3[1];
  *param_1 = *param_3 + *param_2;
  param_1[1] = lVar2 + lVar1;
  return param_1;
}

