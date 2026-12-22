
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
  puVar4 = param_2;
  if (param_1 == 0) {
    do {
      uVar1 = *puVar4;
      puVar3 = puVar4 + 2;
      uVar2 = puVar4[1];
      iVar6 = iVar6 + uVar1 * 0x1000000 + (uVar1 >> 0x18) + iVar5 + (uVar1 & 0xff00) * 0x100 +
                      (uVar1 >> 8 & 0xff00);
      iVar5 = iVar6 + (uVar2 & 0xff00) * 0x100 + iVar5 + (uVar2 >> 0x18 | uVar2 << 0x18) +
                      (uVar2 >> 8 & 0xff00);
      puVar4 = puVar3;
    } while (puVar3 < (uint *)((long)param_2 + (long)param_3));
  }
  else {
    do {
      puVar3 = puVar4 + 2;
      iVar6 = iVar6 + *puVar4 + iVar5;
      iVar5 = iVar5 + puVar4[1] + iVar6;
      puVar4 = puVar3;
    } while (puVar3 < (uint *)((long)param_2 + (long)param_3));
  }
  *param_5 = iVar6;
  param_5[1] = iVar5;
  return;
}

