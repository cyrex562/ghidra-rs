
ulong sqlite3DecOrHexToI64(c_char *param_1,ulong *param_2)

{
  usize uVar1;
  ulong uVar2;
  uint uVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  int iVar7;
  ulong uVar8;
  
  if ((*param_1 != 0x30) || ((param_1[1] | 0x20) != 0x78)) {
    uVar1 = strlen(param_1);
    uVar2 = sqlite3Atoi64(param_1,param_2,(uint)uVar1 & 0x3fffffff,1);
    return uVar2;
  }
  uVar2 = 1;
  do {
    uVar4 = uVar2;
    uVar2 = uVar4 + 1;
  } while (param_1[uVar4 + 1] == 0x30);
  uVar6 = uVar2 & 0xffffffff;
  uVar8 = (ulong)param_1[uVar6];
  if (((byte)sqlite3CtypeMap[uVar8] >> 3 & 1) == 0) {
    uVar5 = 0;
    uVar4 = uVar2;
  }
  else {
    uVar5 = 0;
    uVar4 = uVar4 + 2;
    do {
      uVar6 = uVar4;
      iVar7 = (int)uVar8;
      uVar8 = (ulong)param_1[uVar6];
      uVar5 = (ulong)(((uint)(int)(char)(iVar7 << 1) >> 7 & 0xfffffff9) + iVar7 & 0xf) | uVar5 << 4;
      uVar4 = uVar6 + 1;
    } while (((byte)sqlite3CtypeMap[uVar8] >> 3 & 1) != 0);
    uVar4 = uVar6;
  }
  *param_2 = uVar5;
  uVar3 = 0;
  if (0x10 < (int)uVar4 - (int)uVar2 || param_1[uVar6] != 0) {
    uVar3 = 2;
  }
  return (ulong)uVar3;
}

