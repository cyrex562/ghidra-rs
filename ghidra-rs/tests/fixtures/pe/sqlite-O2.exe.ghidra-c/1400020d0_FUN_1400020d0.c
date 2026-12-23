
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_1400020d0(undefined8 param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  uint uVar1;
  byte bVar2;
  char *pcVar3;
  uint uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  ulonglong *puVar7;
  ulonglong *puVar8;
  undefined *puVar9;
  int iVar10;
  longlong *plVar11;
  uint uVar12;
  longlong lVar13;
  longlong *plVar14;
  uint uVar15;
  longlong lVar16;
  longlong lVar17;
  ulonglong uVar18;
  longlong lVar19;
  
  if (DAT_14011cb7c != 0) {
    return 0;
  }
  DAT_14011cb84 = 1;
  if (DAT_14011cb88 == 0) {
    if (DAT_14011ca48 == 0) {
      FUN_140016bf0(4,(longlong *)&PTR_FUN_1401083a8,param_3,(int)param_4);
    }
    _DAT_14011ea50 = 8;
    if (((DAT_14011cb60 == (ulonglong *)0x0) || ((int)DAT_14011cb68 < 0x200)) ||
       ((int)DAT_14011cb6c < 1)) {
      DAT_14011cb60 = (ulonglong *)0x0;
      DAT_14011cb68 = 0;
    }
    uVar6 = (*DAT_14011ca70)(DAT_14011ca80);
    if ((int)uVar6 != 0) {
      _DAT_14011ea50 = 0;
      DAT_14011ea58 = 0;
      DAT_14011ea60 = 0;
      _DAT_14011ea68 = 0;
      return uVar6;
    }
  }
  DAT_14011cb88 = 1;
  if (DAT_14011cb98 == 0) {
    DAT_14011cb98 = 8;
  }
  DAT_14011cb90 = DAT_14011cb90 + 1;
  uVar6 = 0;
  if (DAT_14011cb80 != 0 || DAT_14011cb7c != 0) goto LAB_1400027c5;
  DAT_14011cb80 = 1;
  DAT_14011e990 = 0;
  uRam000000014011e998 = 0;
  _DAT_14011e9a0 = 0;
  uRam000000014011e9a8 = 0;
  _DAT_14011e9b0 = 0;
  uRam000000014011e9b8 = 0;
  _DAT_14011e9c0 = 0;
  uRam000000014011e9c8 = 0;
  _DAT_14011e9d0 = 0;
  uRam000000014011e9d8 = 0;
  _DAT_14011e9e0 = 0;
  uRam000000014011e9e8 = 0;
  _DAT_14011e9f0 = 0;
  uRam000000014011e9f8 = 0;
  _DAT_14011ea00 = 0;
  uRam000000014011ea08 = 0;
  _DAT_14011ea10 = 0;
  uRam000000014011ea18 = 0;
  _DAT_14011ea20 = 0;
  uRam000000014011ea28 = 0;
  _DAT_14011ea30 = 0;
  uRam000000014011ea38 = 0;
  _DAT_14011ea40 = 0;
  lVar19 = 0;
  do {
    pcVar3 = (&PTR_s_sqlite_rename_column_14011dee8)[lVar19 * 9];
    uVar4 = 0;
    if (pcVar3 != (char *)0x0) {
      uVar4 = FUN_1400d1d60((longlong)pcVar3);
      uVar4 = uVar4 & 0x3fffffff;
    }
    iVar10 = (int)((int)*pcVar3 + uVar4) % 0x17;
    lVar17 = (&DAT_14011e990)[iVar10];
    if (lVar17 != 0) {
      lVar13 = lVar17;
LAB_14000225c:
      param_4 = *(longlong *)(lVar13 + 0x38);
      lVar16 = 0;
      do {
        bVar2 = *(byte *)(param_4 + lVar16);
        if (bVar2 == pcVar3[lVar16]) {
          if ((ulonglong)bVar2 == 0) {
            (&DAT_14011dec0)[lVar19 * 9] = *(undefined8 *)(lVar13 + 0x10);
            *(undefined **)(lVar13 + 0x10) = &DAT_14011deb0 + lVar19 * 0x48;
            goto LAB_1400021ec;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)pcVar3[lVar16]])
        goto LAB_1400022a0;
        lVar16 = lVar16 + 1;
      } while( true );
    }
LAB_1400022b0:
    (&DAT_14011dec0)[lVar19 * 9] = 0;
    (&DAT_14011def0)[lVar19 * 9] = lVar17;
    (&DAT_14011e990)[iVar10] = &DAT_14011deb0 + lVar19 * 0x48;
LAB_1400021ec:
    lVar19 = lVar19 + 1;
  } while (lVar19 != 5);
  lVar19 = 0;
  do {
    pcVar3 = (&PTR_s_row_number_14011e058)[lVar19 * 9];
    uVar4 = 0;
    if (pcVar3 != (char *)0x0) {
      uVar4 = FUN_1400d1d60((longlong)pcVar3);
      uVar4 = uVar4 & 0x3fffffff;
    }
    iVar10 = (int)((int)*pcVar3 + uVar4) % 0x17;
    lVar17 = (&DAT_14011e990)[iVar10];
    if (lVar17 != 0) {
      lVar13 = lVar17;
LAB_14000235c:
      param_4 = *(longlong *)(lVar13 + 0x38);
      lVar16 = 0;
      do {
        bVar2 = *(byte *)(param_4 + lVar16);
        if (bVar2 == pcVar3[lVar16]) {
          if ((ulonglong)bVar2 == 0) {
            (&DAT_14011e030)[lVar19 * 9] = *(undefined8 *)(lVar13 + 0x10);
            *(undefined **)(lVar13 + 0x10) = &DAT_14011e020 + lVar19 * 0x48;
            goto LAB_1400022ec;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)pcVar3[lVar16]])
        goto LAB_1400023a0;
        lVar16 = lVar16 + 1;
      } while( true );
    }
LAB_1400023b0:
    (&DAT_14011e030)[lVar19 * 9] = 0;
    (&DAT_14011e060)[lVar19 * 9] = lVar17;
    (&DAT_14011e990)[iVar10] = &DAT_14011e020 + lVar19 * 0x48;
LAB_1400022ec:
    lVar19 = lVar19 + 1;
  } while (lVar19 != 0xf);
  lVar19 = 0;
  do {
    pcVar3 = (&PTR_s_julianday_14011e498)[lVar19 * 9];
    uVar4 = 0;
    if (pcVar3 != (char *)0x0) {
      uVar4 = FUN_1400d1d60((longlong)pcVar3);
      uVar4 = uVar4 & 0x3fffffff;
    }
    iVar10 = (int)((int)*pcVar3 + uVar4) % 0x17;
    lVar17 = (&DAT_14011e990)[iVar10];
    if (lVar17 != 0) {
      lVar13 = lVar17;
LAB_14000245c:
      param_4 = *(longlong *)(lVar13 + 0x38);
      lVar16 = 0;
      do {
        bVar2 = *(byte *)(param_4 + lVar16);
        if (bVar2 == pcVar3[lVar16]) {
          if ((ulonglong)bVar2 == 0) {
            (&DAT_14011e470)[lVar19 * 9] = *(undefined8 *)(lVar13 + 0x10);
            *(undefined **)(lVar13 + 0x10) = &DAT_14011e460 + lVar19 * 0x48;
            goto LAB_1400023ec;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)pcVar3[lVar16]])
        goto LAB_1400024a0;
        lVar16 = lVar16 + 1;
      } while( true );
    }
LAB_1400024b0:
    (&DAT_14011e470)[lVar19 * 9] = 0;
    (&DAT_14011e4a0)[lVar19 * 9] = lVar17;
    (&DAT_14011e990)[iVar10] = &DAT_14011e460 + lVar19 * 0x48;
LAB_1400023ec:
    lVar19 = lVar19 + 1;
  } while (lVar19 != 8);
  lVar19 = 0;
  do {
    pcVar3 = (&PTR_s_implies_nonnull_row_14011cc98)[lVar19 * 9];
    uVar4 = 0;
    if (pcVar3 != (char *)0x0) {
      uVar4 = FUN_1400d1d60((longlong)pcVar3);
      uVar4 = uVar4 & 0x3fffffff;
    }
    puVar9 = &DAT_14011cc60 + lVar19 * 0x48;
    plVar14 = (longlong *)(ulonglong)(uint)(((int)((int)*pcVar3 + uVar4) / 0x17) * 0x18);
    iVar10 = (int)((int)*pcVar3 + uVar4) % 0x17;
    plVar11 = (longlong *)(&DAT_14011e990)[iVar10];
    if (plVar11 != (longlong *)0x0) {
      plVar14 = plVar11;
LAB_14000255c:
      param_4 = plVar14[7];
      lVar17 = 0;
      do {
        bVar2 = *(byte *)(param_4 + lVar17);
        if (bVar2 == pcVar3[lVar17]) {
          if ((ulonglong)bVar2 == 0) {
            (&DAT_14011cc70)[lVar19 * 9] = plVar14[2];
            plVar14[2] = (longlong)puVar9;
            goto LAB_1400024ec;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)pcVar3[lVar17]])
        goto LAB_1400025a0;
        lVar17 = lVar17 + 1;
      } while( true );
    }
LAB_1400025b0:
    (&DAT_14011cc70)[lVar19 * 9] = 0;
    (&DAT_14011cca0)[lVar19 * 9] = plVar11;
    (&DAT_14011e990)[iVar10] = puVar9;
LAB_1400024ec:
    lVar19 = lVar19 + 1;
  } while (lVar19 != 0x41);
  if (DAT_14011cb8c == 0) {
    if (DAT_14011cae0 == (code *)0x0) {
      plVar11 = (longlong *)&DAT_140108438;
      FUN_140016bf0(0x12,(longlong *)&DAT_140108438,plVar14,(int)param_4);
    }
    puVar9 = DAT_14011cad8;
    uVar6 = (*DAT_14011cae0)();
    if ((int)uVar6 == 0) goto LAB_1400025d2;
  }
  else {
LAB_1400025d2:
    DAT_14011cb8c = 1;
    uVar5 = FUN_1400020d0(puVar9,plVar11,plVar14,param_4);
    uVar6 = 7;
    if ((int)uVar5 == 0) {
      lVar19 = FUN_140002c10(10);
      uVar6 = 7;
      if (lVar19 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar10 = (*DAT_14011ca60)(lVar19);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar10;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)();
        FUN_140006cd0();
        uVar5 = FUN_1400020d0(lVar19,plVar11,plVar14,param_4);
        uVar6 = 1;
        if (((int)uVar5 == 0) && (DAT_14011e840 != 0)) {
          _DAT_14011e6c0 = DAT_14011e840;
          _DAT_14011e6a4 = 0x18;
          if (0x18 < *(uint *)(DAT_14011e840 + 4)) {
            _DAT_14011e6a4 = *(uint *)(DAT_14011e840 + 4);
          }
          uVar6 = FUN_140002900(0x14011e6a0,0);
          if ((int)uVar6 == 0) {
            if (DAT_14011eae8 != 0) {
              uVar4 = 0;
              if (DAT_14011cb60 != (ulonglong *)0x0) {
                uVar4 = DAT_14011cb6c;
              }
              DAT_14011eaf4 = DAT_14011cb68 & 0xfffffff8;
              if (uVar4 == 0) {
                DAT_14011eaf4 = 0;
              }
              DAT_14011eb08 = DAT_14011cb60;
              DAT_14011eaf8 = uVar4;
              DAT_14011eb20 = uVar4;
              if ((int)uVar4 < 0x5b) {
                DAT_14011eafc = (int)uVar4 / 10 + 1;
                DAT_14011eb00 = DAT_14011cb60;
                DAT_14011eb18 = 0;
                DAT_14011eb24 = 0;
                if (uVar4 == 0) goto LAB_1400028ef;
              }
              else {
                DAT_14011eafc = 10;
              }
              DAT_14011eb24 = 0;
              DAT_14011eb00 = DAT_14011cb60;
              lVar19 = (longlong)(int)DAT_14011eaf4;
              uVar1 = uVar4 - 1;
              uVar18 = 0;
              uVar15 = uVar4 & 7;
              DAT_14011eb18 = (ulonglong)uVar15;
              if (uVar15 != 0) {
                puVar8 = (ulonglong *)0x0;
                do {
                  puVar7 = DAT_14011eb08;
                  *puVar7 = (ulonglong)puVar8;
                  DAT_14011eb08 = (ulonglong *)((longlong)puVar7 + lVar19);
                  uVar12 = (int)uVar18 + 1;
                  uVar18 = (ulonglong)uVar12;
                  puVar8 = puVar7;
                } while (uVar15 != uVar12);
                uVar18 = (longlong)DAT_14011eb08 - lVar19;
                uVar4 = uVar4 - uVar12;
                DAT_14011eb18 = uVar18;
              }
              if (6 < uVar1) {
                puVar8 = DAT_14011eb08;
                do {
                  *puVar8 = uVar18;
                  *(ulonglong **)((longlong)puVar8 + lVar19) = puVar8;
                  *(longlong *)((longlong)puVar8 + lVar19 * 2) = (longlong)puVar8 + lVar19;
                  DAT_14011eb08 = (ulonglong *)((longlong)puVar8 + lVar19 + lVar19 * 7);
                  *(longlong *)((longlong)puVar8 + lVar19 * 3) = (longlong)puVar8 + lVar19 * 2;
                  *(longlong *)((longlong)puVar8 + lVar19 * 4) = (longlong)puVar8 + lVar19 * 3;
                  *(longlong *)((longlong)puVar8 + lVar19 * 5) = (longlong)puVar8 + lVar19 * 4;
                  *(longlong *)((longlong)puVar8 + lVar19 * 6) = (longlong)puVar8 + lVar19 * 5;
                  uVar18 = (longlong)puVar8 + lVar19 * 7;
                  *(longlong *)((longlong)puVar8 + lVar19 * 7) = (longlong)puVar8 + lVar19 * 6;
                  uVar4 = uVar4 - 8;
                  puVar8 = DAT_14011eb08;
                } while (uVar4 != 0);
                DAT_14011eb18 = (longlong)DAT_14011eb08 - lVar19;
              }
            }
LAB_1400028ef:
            DAT_14011cb7c = 1;
            uVar6 = 0;
          }
        }
      }
    }
  }
  DAT_14011cb80 = 0;
LAB_1400027c5:
  if (DAT_14011cb90 + -1 == 0 || DAT_14011cb90 < 1) {
    DAT_14011cb98 = 0;
  }
  DAT_14011cb90 = DAT_14011cb90 + -1;
  return uVar6;
LAB_1400022a0:
  lVar13 = *(longlong *)(lVar13 + 0x40);
  if (lVar13 == 0) goto LAB_1400022b0;
  goto LAB_14000225c;
LAB_1400023a0:
  lVar13 = *(longlong *)(lVar13 + 0x40);
  if (lVar13 == 0) goto LAB_1400023b0;
  goto LAB_14000235c;
LAB_1400024a0:
  lVar13 = *(longlong *)(lVar13 + 0x40);
  if (lVar13 == 0) goto LAB_1400024b0;
  goto LAB_14000245c;
LAB_1400025a0:
  plVar14 = (longlong *)plVar14[8];
  if (plVar14 == (longlong *)0x0) goto LAB_1400025b0;
  goto LAB_14000255c;
}

