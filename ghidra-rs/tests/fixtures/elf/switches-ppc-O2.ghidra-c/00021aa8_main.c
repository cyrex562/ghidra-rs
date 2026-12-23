
uint main(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  uint param1;
  uint uVar6;
  
  param1 = 0;
  if (-0x14 < param_1) {
    uVar6 = 0;
    iVar5 = (param_1 + 0x13U & ~((int)(param_1 + 0x13U) >> 0x1f)) + 1;
    do {
      iVar1 = dispatch8(uVar6 % 9,uVar6);
      iVar2 = dispatch_offset(uVar6 % 0x14,uVar6);
      iVar3 = dispatch_fall(uVar6 % 9,uVar6);
      iVar4 = classify_char(uVar6 % 0xc + 0x61);
      iVar5 = iVar5 + -1;
      param1 = iVar1 + param1 + iVar2 + iVar3 + iVar4;
      uVar6 = uVar6 + 1;
    } while (iVar5 != 0);
  }
  printf("%d\n",param1);
  return param1 & 1;
}

