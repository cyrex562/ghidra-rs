
void FUN_140023e60(int param_1,uint *param_2,int param_3,int *param_4,int *param_5)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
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
  puVar4 = (uint *)((longlong)param_3 + (longlong)param_2);
  if (param_1 == 0) {
    do {
      uVar2 = *param_2;
      uVar3 = param_2[1];
      iVar6 = iVar6 + iVar5 +
              (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18);
      iVar5 = (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18) +
              iVar5 + iVar6;
      param_2 = param_2 + 2;
    } while (param_2 < puVar4);
  }
  else {
    do {
      iVar6 = iVar6 + iVar5 + *param_2;
      puVar1 = param_2 + 1;
      param_2 = param_2 + 2;
      iVar5 = iVar5 + *puVar1 + iVar6;
    } while (param_2 < puVar4);
  }
  *param_5 = iVar6;
  param_5[1] = iVar5;
  return;
}

