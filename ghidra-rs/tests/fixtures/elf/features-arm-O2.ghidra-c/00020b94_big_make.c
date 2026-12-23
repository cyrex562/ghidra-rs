
void big_make(int *param_1,int param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  double in_d0;
  i64 iVar4;
  i64 iVar5;
  i64 iVar6;
  i64 iVar7;
  
  param_1[0xd] = 0;
  iVar1 = *(int *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  iVar2 = *(int *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  iVar3 = *(int *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  *param_1 = 0;
  param_1[1] = iVar1;
  param_1[2] = iVar2;
  param_1[3] = iVar3;
  *param_1 = param_2;
  param_1[4] = 0;
  param_1[5] = iVar1;
  param_1[6] = iVar2;
  param_1[7] = iVar3;
  param_1[8] = 0;
  param_1[9] = iVar1;
  param_1[10] = iVar2;
  param_1[0xb] = iVar3;
  param_1[0xc] = 0;
  *(double *)(param_1 + 4) = in_d0 + 1.0;
  *(double *)(param_1 + 2) = in_d0 + 0.0;
  *(double *)(param_1 + 8) = in_d0 + 3.0;
  *(double *)(param_1 + 6) = in_d0 + 2.0;
  iVar4 = __aeabi_d2lz();
  iVar5 = __aeabi_d2lz();
  iVar6 = __aeabi_d2lz();
  iVar7 = __aeabi_d2lz();
  *(i64 *)(param_1 + 0xe) = iVar4 + iVar5 + iVar6 + iVar7;
  snprintf((char *)(param_1 + 10),0x10,"big-%d",param_2);
  return;
}

