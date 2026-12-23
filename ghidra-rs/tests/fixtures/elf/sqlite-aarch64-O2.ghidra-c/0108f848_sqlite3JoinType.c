
uint sqlite3JoinType(undefined8 param_1,undefined8 *param_2,undefined8 *param_3,undefined8 *param_4)

{
  undefined *puVar1;
  long lVar2;
  long lVar3;
  byte bVar4;
  uint uVar5;
  long lVar6;
  byte *pbVar7;
  byte *pbVar8;
  uint uVar9;
  char cVar10;
  uint uVar11;
  char cVar12;
  
  if (param_2 == (undefined8 *)0x0) {
    uVar5 = 0;
    goto LAB_0108fa28;
  }
  uVar5 = *(uint *)(param_2 + 1);
  lVar6 = 0;
  do {
    lVar2 = lVar6 * 3;
    if ((uVar5 == (byte)(&DAT_0100bc4d)[lVar2]) && ((byte *)*param_2 != (byte *)0x0)) {
      if (uVar5 != 0) {
        uVar9 = uVar5 + 1;
        pbVar7 = (byte *)*param_2;
        pbVar8 = (byte *)("naturaleftouterightfullinnercross" +
                         (byte)(&sqlite3JoinType_aKeyword)[lVar2]);
        while( true ) {
          if ((ulong)*pbVar7 == 0) break;
          cVar12 = sqlite3UpperToLower[*pbVar7];
          cVar10 = sqlite3UpperToLower[*pbVar8];
          if (cVar12 != cVar10) goto LAB_0108f890;
          uVar9 = uVar9 - 1;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
          if (uVar9 < 2) goto LAB_0108f8f8;
        }
        cVar12 = '\0';
        cVar10 = sqlite3UpperToLower[*pbVar8];
LAB_0108f890:
        if (cVar12 != cVar10) goto LAB_0108f898;
      }
LAB_0108f8f8:
      uVar5 = (uint)(byte)(&DAT_0100bc4e)[lVar2];
      if (param_3 == (undefined8 *)0x0) goto LAB_0108fa28;
      uVar9 = *(uint *)(param_3 + 1);
      lVar6 = 0;
      goto LAB_0108f934;
    }
LAB_0108f898:
    lVar6 = lVar6 + 1;
  } while (lVar6 != 7);
  uVar5 = 0;
  goto LAB_0108f9a4;
LAB_0108f934:
  do {
    lVar3 = lVar6 * 3;
    if ((uVar9 == (byte)(&DAT_0100bc4d)[lVar3]) && ((byte *)*param_3 != (byte *)0x0)) {
      if (uVar9 != 0) {
        uVar11 = uVar9 + 1;
        pbVar7 = (byte *)*param_3;
        pbVar8 = (byte *)("naturaleftouterightfullinnercross" +
                         (byte)(&sqlite3JoinType_aKeyword)[lVar3]);
        while( true ) {
          if ((ulong)*pbVar7 == 0) break;
          cVar12 = sqlite3UpperToLower[*pbVar7];
          cVar10 = sqlite3UpperToLower[*pbVar8];
          if (cVar12 != cVar10) goto LAB_0108f920;
          uVar11 = uVar11 - 1;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
          if (uVar11 < 2) goto LAB_0108f988;
        }
        cVar12 = '\0';
        cVar10 = sqlite3UpperToLower[*pbVar8];
LAB_0108f920:
        if (cVar12 != cVar10) goto LAB_0108f928;
      }
LAB_0108f988:
      bVar4 = (&DAT_0100bc4e)[lVar2] | (&DAT_0100bc4e)[lVar3];
      uVar5 = (uint)bVar4;
      if (param_4 == (undefined8 *)0x0) goto LAB_0108fa28;
      uVar9 = *(uint *)(param_4 + 1);
      lVar6 = 0;
      goto LAB_0108f9cc;
    }
LAB_0108f928:
    lVar6 = lVar6 + 1;
  } while (lVar6 != 7);
  goto LAB_0108f9a4;
LAB_0108f9cc:
  do {
    lVar2 = lVar6 * 3;
    if ((uVar9 == (byte)(&DAT_0100bc4d)[lVar2]) && ((byte *)*param_4 != (byte *)0x0)) {
      if (uVar9 != 0) {
        uVar11 = uVar9 + 1;
        pbVar7 = (byte *)*param_4;
        pbVar8 = (byte *)("naturaleftouterightfullinnercross" +
                         (byte)(&sqlite3JoinType_aKeyword)[lVar2]);
        while( true ) {
          if ((ulong)*pbVar7 == 0) break;
          cVar12 = sqlite3UpperToLower[*pbVar7];
          cVar10 = sqlite3UpperToLower[*pbVar8];
          if (cVar12 != cVar10) goto LAB_0108f9b8;
          uVar11 = uVar11 - 1;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
          if (uVar11 < 2) goto LAB_0108fa20;
        }
        cVar12 = '\0';
        cVar10 = sqlite3UpperToLower[*pbVar8];
LAB_0108f9b8:
        if (cVar12 != cVar10) goto LAB_0108f9c0;
      }
LAB_0108fa20:
      uVar5 = (uint)(bVar4 | (&DAT_0100bc4e)[lVar2]);
      goto LAB_0108fa28;
    }
LAB_0108f9c0:
    lVar6 = lVar6 + 1;
  } while (lVar6 != 7);
LAB_0108f9a4:
  uVar5 = uVar5 | 0x40;
LAB_0108fa28:
  if ((((uVar5 ^ 0xffffffff) & 0x21) == 0) || ((uVar5 >> 6 & 1) != 0)) {
    puVar1 = &DAT_0100604e;
    if (param_4 == (undefined8 *)0x0) {
      puVar1 = &DAT_0100604f;
    }
    sqlite3ErrorMsg(param_1,"unknown or unsupported join type: %T %T%s%T",param_2,param_3,puVar1);
  }
  else {
    if ((uVar5 >> 5 & 1) == 0) {
      return uVar5;
    }
    if ((uVar5 & 0x18) == 8) {
      return uVar5;
    }
    sqlite3ErrorMsg(param_1,"RIGHT and FULL OUTER JOINs are not currently supported");
  }
  return 1;
}

