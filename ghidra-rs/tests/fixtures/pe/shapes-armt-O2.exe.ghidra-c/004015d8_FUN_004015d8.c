
int FUN_004015d8(uint param_1)

{
  int iVar1;
  int iVar2;
  
  iVar2 = *(int *)(&DAT_0042d014 + (param_1 & 7) * 4);
  iVar1 = FUN_00402358(*(int *)((int)&DAT_0042d030 + (param_1 & 3) * 4 + 4));
  return iVar1 + iVar2;
}

