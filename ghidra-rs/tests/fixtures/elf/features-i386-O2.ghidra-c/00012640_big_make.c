
int * big_make(int *param_1,int param_2,double param_3)

{
  undefined1 auVar1 [16];
  double dVar2;
  
  param_1[0xb] = 0;
  param_1[0xc] = 0;
  param_1[9] = 0;
  param_1[10] = 0;
  *param_1 = param_2;
  *(double *)(param_1 + 1) = param_3 + 0.0;
  *(double *)(param_1 + 3) = param_3 + 1.0;
  dVar2 = param_3 + 3.0;
  auVar1._8_4_ = SUB84(dVar2,0);
  auVar1._0_8_ = param_3 + 2.0;
  auVar1._12_4_ = (int)((ulonglong)dVar2 >> 0x20);
  *(undefined1 (*) [16])(param_1 + 5) = auVar1;
  *(longlong *)(param_1 + 0xd) =
       (longlong)ROUND(param_3 + 0.0) + (longlong)ROUND(param_3 + 1.0) +
       (longlong)ROUND(param_3 + 2.0) + (longlong)ROUND(dVar2);
  snprintf((char *)(param_1 + 9),0x10,"big-%d",param_2);
  return param_1;
}

