
int FUN_1000250c(uint param_1)

{
  int iVar1;
  
  if (param_1 == 0) {
    return 0;
  }
  iVar1 = 1;
  if ((param_1 & 0xffff) == 0) {
    iVar1 = 0x11;
    param_1 = param_1 >> 0x10;
  }
  if ((param_1 & 0xff) == 0) {
    iVar1 = iVar1 + 8;
    param_1 = param_1 >> 8;
  }
  if ((param_1 & 0xf) == 0) {
    iVar1 = iVar1 + 4;
    param_1 = param_1 >> 4;
  }
  if ((param_1 & 3) == 0) {
    iVar1 = iVar1 + 2;
    param_1 = param_1 >> 2;
  }
  return iVar1 - ((param_1 | 0xfffffffe) + (param_1 >> (~param_1 & 1) & 1));
}

