
uint * FUN_140001450(uint *param_1,uint param_2,double param_3)

{
  param_1[0] = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  param_1[3] = 0;
  param_1[4] = 0;
  param_1[5] = 0;
  param_1[6] = 0;
  param_1[7] = 0;
  param_1[8] = 0;
  param_1[9] = 0;
  param_1[10] = 0;
  param_1[0xb] = 0;
  param_1[0xc] = 0;
  param_1[0xd] = 0;
  *param_1 = param_2;
  *(double *)(param_1 + 2) = param_3 + 0.0;
  *(double *)(param_1 + 4) = param_3 + 1.0;
  *(double *)(param_1 + 6) = param_3 + 2.0;
  *(double *)(param_1 + 8) = param_3 + 3.0;
  *(longlong *)(param_1 + 0xe) =
       (longlong)(param_3 + 3.0) +
       (longlong)(param_3 + 2.0) + (longlong)(param_3 + 0.0) + (longlong)(param_3 + 1.0);
  FUN_140003290(param_1 + 10,0x10,"big-%d",(ulonglong)param_2);
  return param_1;
}

