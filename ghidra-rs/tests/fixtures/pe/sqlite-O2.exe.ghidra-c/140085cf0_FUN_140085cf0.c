
undefined8 FUN_140085cf0(longlong param_1,byte *param_2,byte *param_3,longlong param_4)

{
  byte bVar1;
  undefined8 uVar2;
  byte *pbVar3;
  char cVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar8;
  byte *pbVar9;
  ulonglong uVar10;
  byte *pbVar11;
  char cVar12;
  
  if ((*(uint *)(param_1 + 0x14) & 3) == 2) {
    uVar10 = 1;
    pbVar9 = *(byte **)(param_1 + 8);
    while( true ) {
      pbVar3 = pbVar9 + 1;
      if ((*pbVar9 == 0) || (*pbVar9 == 0x2e)) break;
      uVar10 = uVar10 + 1;
      pbVar9 = pbVar3;
    }
    if (param_4 != 0) {
      if (uVar10 != 1) {
        lVar6 = 0;
        uVar7 = uVar10 & 0xffffffff;
        do {
          uVar5 = (ulonglong)(*(byte **)(param_1 + 8))[lVar6];
          if (uVar5 == 0) {
            cVar12 = (&DAT_1400fd2b0)[*(byte *)(param_4 + lVar6)];
            cVar4 = '\0';
LAB_140085d97:
            if (cVar4 != cVar12) {
              return 0;
            }
            break;
          }
          cVar4 = (&DAT_1400fd2b0)[uVar5];
          cVar12 = (&DAT_1400fd2b0)[*(byte *)(param_4 + lVar6)];
          if (cVar4 != cVar12) goto LAB_140085d97;
          uVar8 = (int)uVar7 - 1;
          uVar7 = (ulonglong)uVar8;
          lVar6 = lVar6 + 1;
        } while (1 < uVar8);
      }
      if (*(char *)(param_4 + -1 + uVar10) != '\0') goto LAB_140085e85;
    }
    uVar10 = 1;
    for (pbVar9 = pbVar9 + 2; (pbVar9[-1] != 0 && (pbVar9[-1] != 0x2e)); pbVar9 = pbVar9 + 1) {
      uVar10 = uVar10 + 1;
    }
    if (param_3 != (byte *)0x0) {
      if (uVar10 != 1) {
        uVar7 = uVar10 & 0xffffffff;
        pbVar11 = param_3;
        do {
          if ((ulonglong)*pbVar3 == 0) {
            cVar12 = (&DAT_1400fd2b0)[*pbVar11];
            cVar4 = '\0';
LAB_140085e38:
            if (cVar4 != cVar12) goto LAB_140085e85;
            break;
          }
          cVar4 = (&DAT_1400fd2b0)[*pbVar3];
          cVar12 = (&DAT_1400fd2b0)[*pbVar11];
          if (cVar4 != cVar12) goto LAB_140085e38;
          pbVar3 = pbVar3 + 1;
          pbVar11 = pbVar11 + 1;
          uVar8 = (int)uVar7 - 1;
          uVar7 = (ulonglong)uVar8;
        } while (1 < uVar8);
      }
      if (param_3[uVar10 - 1] != 0) goto LAB_140085e85;
    }
    uVar2 = 1;
    if (param_2 != (byte *)0x0) {
      do {
        bVar1 = *pbVar9;
        if (bVar1 == *param_2) {
          if ((ulonglong)bVar1 == 0) {
            return 1;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*param_2]) goto LAB_140085e85;
        param_2 = param_2 + 1;
        pbVar9 = pbVar9 + 1;
      } while( true );
    }
  }
  else {
LAB_140085e85:
    uVar2 = 0;
  }
  return uVar2;
}

