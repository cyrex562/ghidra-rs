
int sum_all(void)

{
  uint uVar1;
  longlong in_r3;
  int iVar2;
  uint uVar3;
  int *piVar4;
  int *piVar5;
  int iStack00000008;
  int local_70 [28];
  
  piVar5 = &iStack00000008;
  if ((int)in_r3 < 1) {
    iVar2 = 0;
  }
  else {
    uVar3 = 1;
    iVar2 = 0;
    do {
      if ((uVar3 & 0xff) < 8) {
        uVar1 = uVar3 & 0x3f;
        uVar3 = uVar3 + 1;
        piVar4 = local_70 + uVar1;
      }
      else {
        uVar3 = 8;
        piVar4 = piVar5;
        piVar5 = piVar5 + 1;
      }
      iVar2 = *piVar4 + iVar2;
      in_r3 = in_r3 + -1;
    } while (in_r3 != 0);
  }
  return iVar2;
}

