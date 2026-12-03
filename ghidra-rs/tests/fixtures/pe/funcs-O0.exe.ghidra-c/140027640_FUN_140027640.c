
int FUN_140027640(uint param_1,uint param_2)

{
  int iVar1;
  
  iVar1 = 0;
  for (; param_1 != 0; param_1 = param_1 >> 1) {
    iVar1 = iVar1 + (-(param_1 & 1) & param_2);
    param_2 = param_2 * 2;
  }
  return iVar1;
}

