
int FUN_140080050(char *param_1,int param_2)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  
  iVar4 = 0;
  while (uVar2 = 0, param_1 != (char *)0x0) {
    iVar3 = 0x48;
    if ((((param_2 == 0) || (*param_1 == -0x4f)) || ((param_1[7] & 1U) != 0)) ||
       (iVar3 = 0x2c, *(longlong *)(param_1 + 0x10) != 0)) {
      bVar1 = param_1[5];
    }
    else {
      iVar3 = 0x2c;
      if (*(longlong *)(param_1 + 0x20) == 0) {
        iVar3 = 0x10;
      }
      bVar1 = param_1[5];
    }
    if (((bVar1 & 4) == 0) && (*(longlong *)(param_1 + 8) != 0)) {
      uVar2 = FUN_1400d1d60(*(longlong *)(param_1 + 8));
      iVar3 = iVar3 + (uVar2 & 0x3fffffff) + 1;
    }
    uVar2 = iVar3 + 7U & 0xfffffff8;
    if (param_2 == 0) break;
    param_2 = 1;
    iVar3 = FUN_140080050(*(char **)(param_1 + 0x10),1);
    param_1 = *(char **)(param_1 + 0x18);
    iVar4 = uVar2 + iVar4 + iVar3;
  }
  return uVar2 + iVar4;
}

