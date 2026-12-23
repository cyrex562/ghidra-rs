
int dupedExprSize(char *param_1,int param_2)

{
  byte bVar1;
  int iVar2;
  usize uVar3;
  int iVar4;
  uint uVar5;
  
  iVar4 = 0;
  for (; param_1 != (char *)0x0; param_1 = *(char **)(param_1 + 0x18)) {
    if (((param_2 == 0) || (*param_1 == -0x4f)) || ((param_1[7] & 1U) != 0)) {
      iVar2 = 0x48;
      bVar1 = param_1[5];
    }
    else if (*(long *)(param_1 + 0x10) == 0) {
      iVar2 = 0x10;
      if (*(long *)(param_1 + 0x20) != 0) {
        iVar2 = 0x2c;
      }
      bVar1 = param_1[5];
    }
    else {
      iVar2 = 0x2c;
      bVar1 = param_1[5];
    }
    if (((bVar1 >> 2 & 1) == 0) && (*(c_char **)(param_1 + 8) != (c_char *)0x0)) {
      uVar3 = strlen(*(c_char **)(param_1 + 8));
      iVar2 = ((uint)uVar3 & 0x3fffffff) + iVar2 + 1;
    }
    uVar5 = iVar2 + 7U & 0xfffffff8;
    if (param_2 == 0) goto LAB_010aa02c;
    param_2 = 1;
    iVar2 = dupedExprSize(*(undefined8 *)(param_1 + 0x10),1);
    iVar4 = iVar2 + uVar5 + iVar4;
  }
  uVar5 = 0;
LAB_010aa02c:
  return uVar5 + iVar4;
}

