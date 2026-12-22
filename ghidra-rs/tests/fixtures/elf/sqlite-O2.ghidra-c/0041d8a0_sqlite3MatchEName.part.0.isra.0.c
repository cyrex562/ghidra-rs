
undefined8 sqlite3MatchEName_part_0_isra_0(char *param_1,long param_2,long param_3,long param_4)

{
  byte bVar1;
  ulong uVar2;
  undefined8 uVar3;
  long lVar4;
  ulong uVar5;
  ulong uVar6;
  
  if ((*param_1 == '.') || (*param_1 == '\0')) {
    uVar5 = 0;
    uVar6 = 0;
    uVar2 = 1;
    if (param_4 == 0) goto LAB_0041d92c;
  }
  else {
    uVar2 = 1;
    do {
      uVar5 = uVar2;
      uVar2 = uVar5 + 1;
      if (param_1[uVar5] == '\0') break;
    } while (param_1[uVar5] != '.');
    if (param_4 == 0) goto LAB_0041d92c;
    uVar6 = uVar5 & 0xffffffff;
  }
  uVar3 = sqlite3_strnicmp_part_0(param_1,param_4,uVar6);
  if ((int)uVar3 != 0) {
    return 0;
  }
  if (*(char *)(param_4 + uVar5) != '\0') {
    return uVar3;
  }
  uVar2 = uVar5 + 1;
LAB_0041d92c:
  param_1 = param_1 + uVar2;
  if ((*param_1 == '.') || (*param_1 == '\0')) {
    uVar2 = 0;
    uVar5 = 0;
  }
  else {
    uVar5 = 1;
    do {
      uVar2 = uVar5;
      if (param_1[uVar2] == '\0') break;
      uVar5 = uVar2 + 1;
    } while (param_1[uVar2] != '.');
    uVar5 = uVar2 & 0xffffffff;
  }
  if (param_3 != 0) {
    uVar3 = sqlite3_strnicmp_part_0(param_1,param_3,uVar5);
    if ((int)uVar3 != 0) {
      return 0;
    }
    if (*(char *)(param_3 + uVar2) != '\0') {
      return uVar3;
    }
  }
  if (param_2 == 0) {
    return 1;
  }
  lVar4 = 0;
  do {
    bVar1 = param_1[lVar4 + uVar2 + 1];
    if (bVar1 == *(byte *)(param_2 + lVar4)) {
      if (bVar1 == 0) {
        return 1;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(param_2 + lVar4)]) {
      return 0;
    }
    lVar4 = lVar4 + 1;
  } while( true );
}

