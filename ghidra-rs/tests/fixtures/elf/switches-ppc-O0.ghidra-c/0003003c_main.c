
uint main(int param_1)

{
  ulonglong uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int local_18;
  uint local_14;
  
  local_14 = 0;
  for (local_18 = 0; local_18 < param_1 + 0x14; local_18 = local_18 + 1) {
    iVar2 = dispatch8(local_18 % 9);
    iVar3 = dispatch_offset(local_18 % 0x14);
    iVar4 = dispatch_fall(local_18 % 9);
    uVar1 = (longlong)local_18 / 6 + ((longlong)local_18 >> 0x3f);
    iVar5 = classify_char(local_18 +
                          ((int)((uVar1 & 0xffffffff) >> 1) + (int)((uVar1 & 0xffffffff) >> 0x1f)) *
                          -0xc + 0x61);
    local_14 = local_14 + iVar2 + iVar3 + iVar4 + iVar5;
  }
  printf("%d\n",local_14);
  return local_14 & 1;
}

