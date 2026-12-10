
int big_make(int *param_1,double param_2,int param_3)

{
  int iVar1;
  
  param_1[2] = 0;
  param_1[3] = 0;
  param_1[0] = 0;
  param_1[1] = 0;
  param_1[6] = 0;
  param_1[7] = 0;
  param_1[4] = 0;
  param_1[5] = 0;
  *param_1 = param_3;
  param_1[10] = 0;
  param_1[0xb] = 0;
  param_1[8] = 0;
  param_1[9] = 0;
  *(double *)(param_1 + 4) = param_2 + 1.0;
  *(double *)(param_1 + 6) = param_2 + 2.0;
  *(double *)(param_1 + 2) = param_2 + 0.0;
  *(double *)(param_1 + 8) = param_2 + 3.0;
  param_1[0xc] = 0;
  param_1[0xd] = 0;
  *(long *)(param_1 + 0xe) =
       (long)(param_2 + 0.0) + (long)(param_2 + 1.0) + (long)(param_2 + 2.0) + (long)(param_2 + 3.0)
  ;
  iVar1 = snprintf((char *)(param_1 + 10),0x10,"big-%d",param_3);
  return iVar1;
}

