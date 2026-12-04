
int FUN_140001af0(uint param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = *(int *)(&DAT_14002a0a0 + (longlong)(int)(param_1 & 7) * 4);
  iVar2 = FUN_140002d80((longlong)(&PTR_DAT_14002a0c0)[(int)(param_1 & 3)]);
  return iVar1 + iVar2;
}

