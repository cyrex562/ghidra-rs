
int big_make(int *param_1,double param_2,int param_3)

{
  int iVar1;
  int local_24;
  
  memset(param_1,0,0x40);
  *param_1 = param_3;
  for (local_24 = 0; local_24 < 4; local_24 = local_24 + 1) {
    *(double *)(param_1 + (long)local_24 * 2 + 2) = param_2 + (double)local_24;
    *(long *)(param_1 + 0xe) =
         *(long *)(param_1 + 0xe) + (long)*(double *)(param_1 + (long)local_24 * 2 + 2);
  }
  iVar1 = snprintf((char *)(param_1 + 10),0x10,"big-%d",param_3);
  return iVar1;
}

