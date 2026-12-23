
int FUN_140085950(char *param_1)

{
  byte *pbVar1;
  uint uVar2;
  int iVar3;
  double local_20;
  
  iVar3 = -1;
  if (*param_1 == -0x68) {
    pbVar1 = *(byte **)(param_1 + 8);
    if (pbVar1 == (byte *)0x0) {
      uVar2 = 0;
    }
    else {
      uVar2 = FUN_1400d1d60((longlong)pbVar1);
      uVar2 = uVar2 & 0x3fffffff;
    }
    FUN_140033c30(pbVar1,&local_20,uVar2,1);
    if (local_20 <= 1.0) {
      iVar3 = (int)(local_20 * 134217728.0);
    }
  }
  return iVar3;
}

