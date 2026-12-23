
int FUN_18002361c(uint param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  
  iVar2 = 0;
  for (; param_1 != 0; param_1 = param_1 >> 1) {
    uVar1 = -(param_1 & 1) & param_2;
    param_2 = param_2 << 1;
    iVar2 = uVar1 + iVar2;
  }
  return iVar2;
}

