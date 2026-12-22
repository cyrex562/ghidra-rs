
uint dupedExprSize(char *param_1,int param_2)

{
  int iVar1;
  size_t sVar2;
  uint uVar3;
  long lVar4;
  uint uVar5;
  uint uVar6;
  
  if (param_1 == (char *)0x0) {
    return 0;
  }
  uVar5 = *(uint *)(param_1 + 4);
  uVar3 = uVar5 & 0x400;
  if (param_2 == 0) {
    if ((uVar3 == 0) && (*(char **)(param_1 + 8) != (char *)0x0)) {
      sVar2 = strlen(*(char **)(param_1 + 8));
      uVar5 = ((uint)sVar2 & 0x3fffffff) + 0x50 & 0xfffffff8;
    }
    else {
      uVar5 = 0x48;
    }
    return uVar5;
  }
  uVar6 = 0;
  do {
    if ((*param_1 == -0x4f) || ((uVar5 & 0x1000000) != 0)) {
      if (uVar3 == 0) {
        lVar4 = *(long *)(param_1 + 0x10);
        uVar5 = 0x48;
        goto LAB_0040bbe5;
      }
      lVar4 = *(long *)(param_1 + 0x10);
      uVar5 = 0x48;
    }
    else {
      lVar4 = *(long *)(param_1 + 0x10);
      if ((lVar4 == 0) && (*(long *)(param_1 + 0x20) == 0)) {
        uVar5 = 0x10;
        if (uVar3 == 0) {
LAB_0040bbe5:
          if (*(char **)(param_1 + 8) == (char *)0x0) {
            uVar5 = uVar5 + 7 & 0xfffffff8;
          }
          else {
            sVar2 = strlen(*(char **)(param_1 + 8));
            uVar5 = uVar5 + 8 + ((uint)sVar2 & 0x3fffffff) & 0xfffffff8;
          }
        }
      }
      else {
        uVar5 = 0x30;
        if (uVar3 == 0) {
          uVar5 = 0x2c;
          goto LAB_0040bbe5;
        }
      }
    }
    iVar1 = dupedExprSize(lVar4,1);
    param_1 = *(char **)(param_1 + 0x18);
    uVar6 = uVar6 + iVar1 + uVar5;
    if (param_1 == (char *)0x0) {
      return uVar6;
    }
    uVar5 = *(uint *)(param_1 + 4);
    uVar3 = uVar5 & 0x400;
  } while( true );
}

