
void matmul2(long param_1,int *param_2,long param_3)

{
  long lVar1;
  
  lVar1 = 0;
  do {
    *(int *)(param_3 + lVar1) =
         *(int *)(param_1 + lVar1) * *param_2 + *(int *)(param_1 + 4 + lVar1) * param_2[2];
    *(int *)(param_3 + 4 + lVar1) =
         *(int *)(param_1 + lVar1) * param_2[1] + *(int *)(param_1 + 4 + lVar1) * param_2[3];
    lVar1 = lVar1 + 8;
  } while (lVar1 != 0x10);
  return;
}

