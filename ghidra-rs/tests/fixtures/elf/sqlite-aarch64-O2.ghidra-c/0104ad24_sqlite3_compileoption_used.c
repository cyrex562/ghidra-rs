
undefined8 sqlite3_compileoption_used(byte *param_1)

{
  byte bVar1;
  char cVar2;
  usize uVar3;
  long lVar4;
  char *pcVar5;
  char cVar6;
  char *pcVar7;
  uint uVar8;
  byte *pbVar9;
  uint uVar10;
  c_char *pcVar11;
  c_char *s;
  
  if (param_1 == (byte *)0x0) {
    s = (c_char *)0x0;
    uVar8 = 0;
    goto LAB_0104aee4;
  }
  bVar1 = *param_1;
  if (bVar1 == 0) {
    cVar6 = '\0';
    pcVar5 = "SQLITE_";
LAB_0104aec0:
    lVar4 = 7;
    if (cVar6 != sqlite3UpperToLower[(byte)*pcVar5]) {
      lVar4 = 0;
    }
  }
  else {
    if ((bVar1 & 0xdf) != 0x53) {
      pcVar7 = sqlite3UpperToLower + bVar1;
      pcVar5 = "SQLITE_";
LAB_0104aebc:
      cVar6 = *pcVar7;
      goto LAB_0104aec0;
    }
    bVar1 = param_1[1];
    if (bVar1 == 0) {
      cVar6 = '\0';
      pcVar5 = "QLITE_";
      goto LAB_0104aec0;
    }
    if ((bVar1 & 0xdf) != 0x51) {
      pcVar7 = sqlite3UpperToLower + bVar1;
      pcVar5 = "QLITE_";
      goto LAB_0104aebc;
    }
    bVar1 = param_1[2];
    if (bVar1 == 0) {
      cVar6 = '\0';
      pcVar5 = "LITE_";
      goto LAB_0104aec0;
    }
    if ((bVar1 & 0xdf) != 0x4c) {
      pcVar7 = sqlite3UpperToLower + bVar1;
      pcVar5 = "LITE_";
      goto LAB_0104aebc;
    }
    bVar1 = param_1[3];
    if (bVar1 == 0) {
      cVar6 = '\0';
      pcVar5 = "ITE_";
      goto LAB_0104aec0;
    }
    if ((bVar1 & 0xdf) != 0x49) {
      pcVar7 = sqlite3UpperToLower + bVar1;
      pcVar5 = "ITE_";
      goto LAB_0104aebc;
    }
    bVar1 = param_1[4];
    if (bVar1 == 0) {
      cVar6 = '\0';
      pcVar5 = "TE_";
      goto LAB_0104aec0;
    }
    if ((bVar1 & 0xdf) != 0x54) {
      pcVar7 = sqlite3UpperToLower + bVar1;
      pcVar5 = "TE_";
      goto LAB_0104aebc;
    }
    bVar1 = param_1[5];
    if (bVar1 == 0) {
      cVar6 = '\0';
      pcVar5 = "E_";
      goto LAB_0104aec0;
    }
    if ((bVar1 & 0xdf) != 0x45) {
      pcVar7 = sqlite3UpperToLower + bVar1;
      pcVar5 = "E_";
      goto LAB_0104aebc;
    }
    bVar1 = param_1[6];
    if (bVar1 == 0) {
      cVar6 = '\0';
      pcVar5 = "_";
      goto LAB_0104aec0;
    }
    if (bVar1 != 0x5f) {
      pcVar7 = sqlite3UpperToLower + bVar1;
      pcVar5 = "_";
      goto LAB_0104aebc;
    }
    lVar4 = 7;
  }
  s = param_1 + lVar4;
  uVar3 = strlen(s);
  uVar8 = (uint)uVar3 & 0x3fffffff;
LAB_0104aee4:
  lVar4 = 0;
  do {
    if (param_1 != (byte *)0x0) {
      if (uVar8 != 0) {
        pbVar9 = (&sqlite3azCompileOpt)[lVar4];
        pcVar11 = s;
        uVar10 = uVar8 + 1;
        do {
          if ((ulong)*pcVar11 == 0) {
            cVar6 = '\0';
            cVar2 = sqlite3UpperToLower[*pbVar9];
LAB_0104af74:
            if (cVar6 != cVar2) goto LAB_0104af18;
            break;
          }
          cVar6 = sqlite3UpperToLower[*pcVar11];
          cVar2 = sqlite3UpperToLower[*pbVar9];
          if (cVar6 != cVar2) goto LAB_0104af74;
          uVar10 = uVar10 - 1;
          pbVar9 = pbVar9 + 1;
          pcVar11 = pcVar11 + 1;
        } while (1 < uVar10);
      }
      if ((sqlite3CtypeMap[(byte)(&sqlite3azCompileOpt)[lVar4][uVar8]] & 0x46) == 0) {
        return 1;
      }
    }
LAB_0104af18:
    lVar4 = lVar4 + 1;
    if (lVar4 == 0x25) {
      return 0;
    }
  } while( true );
}

