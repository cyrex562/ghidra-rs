
int FUN_140001990(int param_1)

{
  int iVar1;
  int *piVar2;
  int local_18;
  int local_14;
  int local_10;
  undefined4 local_c [3];
  
  local_18 = param_1 << 1;
  piVar2 = FUN_140001a30(local_c,&local_18);
  local_14 = FUN_140002fe0(param_1 + 3,*piVar2);
  local_10 = FUN_140003040(local_14,5,0x3c);
  iVar1 = FUN_140003040(param_1 * 100,0x32,0xfa);
  return local_10 + iVar1;
}

