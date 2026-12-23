
uint getSafetyLevel(c_char *param_1,int param_2,uint param_3)

{
  uint uVar1;
  char cVar2;
  char cVar3;
  usize uVar4;
  ulong uVar5;
  byte *pbVar6;
  c_char *pcVar7;
  uint uVar8;
  uint local_14;
  
  if (*param_1 - 0x3a < 0xfffffff6) {
    uVar4 = strlen(param_1);
    uVar5 = 0;
    uVar1 = (uint)uVar4 & 0x3fffffff;
    do {
      if (uVar1 == (byte)(&getSafetyLevel_iLength)[uVar5]) {
        if ((uVar4 & 0x3fffffff) != 0) {
          uVar8 = uVar1 + 1;
          pbVar6 = (byte *)("onoffalseyestruextrafull" + (byte)(&getSafetyLevel_iOffset)[uVar5]);
          pcVar7 = param_1;
          do {
            if ((ulong)*pbVar6 == 0) {
              cVar3 = '\0';
              cVar2 = sqlite3UpperToLower[*pcVar7];
LAB_010e3f50:
              if (cVar3 != cVar2) goto LAB_010e3eec;
              break;
            }
            cVar3 = sqlite3UpperToLower[*pbVar6];
            cVar2 = sqlite3UpperToLower[*pcVar7];
            if (cVar3 != cVar2) goto LAB_010e3f50;
            uVar8 = uVar8 - 1;
            pbVar6 = pbVar6 + 1;
            pcVar7 = pcVar7 + 1;
          } while (1 < uVar8);
        }
        if ((param_2 == 0) || ((uVar5 | 0xfffffff8) < 0xfffffffe)) {
          return (uint)(byte)(&getSafetyLevel_iValue)[uVar5];
        }
      }
LAB_010e3eec:
      uVar5 = uVar5 + 1;
    } while (uVar5 != 8);
  }
  else {
    local_14 = 0;
    sqlite3GetInt32(param_1,&local_14);
    param_3 = local_14;
  }
  return param_3;
}

