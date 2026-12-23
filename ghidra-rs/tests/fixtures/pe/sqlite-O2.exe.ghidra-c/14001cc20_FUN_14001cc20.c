
undefined8 FUN_14001cc20(byte *param_1)

{
  byte bVar1;
  undefined *puVar2;
  uint uVar3;
  char *pcVar4;
  char cVar5;
  ulonglong uVar6;
  char *pcVar7;
  longlong lVar8;
  longlong lVar9;
  byte *pbVar10;
  char cVar11;
  uint uVar12;
  
  if (param_1 == (byte *)0x0) {
    pbVar10 = (byte *)0x0;
    uVar3 = 0;
    goto LAB_14001cdd9;
  }
  bVar1 = *param_1;
  cVar5 = '\0';
  if ((ulonglong)bVar1 == 0) {
    pcVar7 = "SQLITE_";
LAB_14001cdae:
    lVar9 = 7;
    if (cVar5 != (&DAT_1400fd2b0)[(byte)*pcVar7]) {
      lVar9 = 0;
    }
  }
  else {
    if ((bVar1 & 0xdf) != 0x53) {
      pcVar4 = &DAT_1400fd2b0 + bVar1;
      pcVar7 = "SQLITE_";
LAB_14001cdab:
      cVar5 = *pcVar4;
      goto LAB_14001cdae;
    }
    bVar1 = param_1[1];
    if ((ulonglong)bVar1 == 0) {
      pcVar7 = "QLITE_";
      goto LAB_14001cdae;
    }
    if ((bVar1 & 0xdf) != 0x51) {
      pcVar4 = &DAT_1400fd2b0 + bVar1;
      pcVar7 = "QLITE_";
      goto LAB_14001cdab;
    }
    bVar1 = param_1[2];
    if ((ulonglong)bVar1 == 0) {
      pcVar7 = "LITE_";
      goto LAB_14001cdae;
    }
    if ((bVar1 & 0xdf) != 0x4c) {
      pcVar4 = &DAT_1400fd2b0 + bVar1;
      pcVar7 = "LITE_";
      goto LAB_14001cdab;
    }
    bVar1 = param_1[3];
    if ((ulonglong)bVar1 == 0) {
      pcVar7 = "ITE_";
      goto LAB_14001cdae;
    }
    if ((bVar1 & 0xdf) != 0x49) {
      pcVar4 = &DAT_1400fd2b0 + bVar1;
      pcVar7 = "ITE_";
      goto LAB_14001cdab;
    }
    bVar1 = param_1[4];
    if ((ulonglong)bVar1 == 0) {
      pcVar7 = "TE_";
      goto LAB_14001cdae;
    }
    if ((bVar1 & 0xdf) != 0x54) {
      pcVar4 = &DAT_1400fd2b0 + bVar1;
      pcVar7 = "TE_";
      goto LAB_14001cdab;
    }
    bVar1 = param_1[5];
    if ((ulonglong)bVar1 == 0) {
      pcVar7 = "E_";
      goto LAB_14001cdae;
    }
    if ((bVar1 & 0xdf) != 0x45) {
      pcVar4 = &DAT_1400fd2b0 + bVar1;
      pcVar7 = "E_";
      goto LAB_14001cdab;
    }
    uVar6 = (ulonglong)param_1[6];
    if (uVar6 == 0) {
      pcVar7 = "_";
      goto LAB_14001cdae;
    }
    lVar9 = 7;
    if (uVar6 != 0x5f) {
      pcVar4 = &DAT_1400fd2b0 + uVar6;
      pcVar7 = "_";
      goto LAB_14001cdab;
    }
  }
  pbVar10 = param_1 + lVar9;
  uVar3 = FUN_1400d1d60((longlong)pbVar10);
  uVar3 = uVar3 & 0x3fffffff;
LAB_14001cdd9:
  lVar9 = 0;
  do {
    if (param_1 != (byte *)0x0) {
      puVar2 = (&PTR_s_ATOMIC_INTRINSICS_1_140108920)[lVar9];
      if ((ulonglong)uVar3 != 0) {
        lVar8 = 0;
        uVar12 = uVar3 + 1;
        do {
          if ((ulonglong)pbVar10[lVar8] == 0) {
            cVar11 = (&DAT_1400fd2b0)[(byte)puVar2[lVar8]];
            cVar5 = '\0';
LAB_14001ce6b:
            if (cVar5 != cVar11) goto LAB_14001ce0c;
            break;
          }
          cVar5 = (&DAT_1400fd2b0)[pbVar10[lVar8]];
          cVar11 = (&DAT_1400fd2b0)[(byte)puVar2[lVar8]];
          if (cVar5 != cVar11) goto LAB_14001ce6b;
          uVar12 = uVar12 - 1;
          lVar8 = lVar8 + 1;
        } while (1 < uVar12);
      }
      if (((&DAT_1400fd560)[(byte)puVar2[uVar3]] & 0x46) == 0) {
        return 1;
      }
    }
LAB_14001ce0c:
    lVar9 = lVar9 + 1;
    if (lVar9 == 0x25) {
      return 0;
    }
  } while( true );
}

