
void walChecksumBytes(int param_1,uint *param_2,int param_3,int *param_4,int *param_5)

{
  uint uVar1;
  uint uVar2;
  uint *puVar3;
  uint *puVar4;
  int iVar5;
  int iVar6;
  
  if (param_4 == (int *)0x0) {
    iVar5 = 0;
    iVar6 = 0;
  }
  else {
    iVar6 = *param_4;
    iVar5 = param_4[1];
  }
  puVar3 = (uint *)((long)param_2 + (long)param_3);
  if (param_1 == 0) {
    do {
      puVar4 = param_2 + 2;
      uVar1 = (*param_2 & 0xff00ff00) >> 8 | (*param_2 & 0xff00ff) << 8;
      uVar2 = (param_2[1] & 0xff00ff00) >> 8 | (param_2[1] & 0xff00ff) << 8;
      iVar6 = iVar6 + iVar5 + (uVar1 >> 0x10 | uVar1 << 0x10);
      iVar5 = (uVar2 >> 0x10 | uVar2 << 0x10) + iVar5 + iVar6;
      param_2 = puVar4;
    } while (puVar4 < puVar3);
  }
  else {
    do {
      puVar4 = param_2 + 2;
      iVar6 = iVar6 + iVar5 + *param_2;
      iVar5 = param_2[1] + iVar5 + iVar6;
      param_2 = puVar4;
    } while (puVar4 < puVar3);
  }
  *param_5 = iVar6;
  param_5[1] = iVar5;
  return;
}

