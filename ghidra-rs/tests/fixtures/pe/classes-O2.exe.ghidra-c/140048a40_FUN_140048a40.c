
undefined1 *
FUN_140048a40(longlong *param_1,undefined1 *param_2,undefined8 param_3,undefined1 *param_4)

{
  short *psVar1;
  longlong lVar2;
  char cVar3;
  byte bVar4;
  short *psVar5;
  longlong *plVar6;
  undefined *puVar7;
  undefined1 **ppuVar8;
  longlong *plVar9;
  undefined1 *puVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  longlong lVar13;
  undefined **ppuVar14;
  ulonglong uVar15;
  longlong lVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  short *psVar19;
  
  psVar19 = (short *)*param_1;
  psVar5 = (short *)param_1[1];
  if (1 < (ulonglong)((longlong)psVar5 - (longlong)psVar19)) {
    cVar3 = (char)*psVar19;
    uVar17 = 0;
    param_4 = &DAT_140061030;
    uVar15 = 0x3e;
    do {
      while( true ) {
        uVar18 = uVar17 + uVar15 >> 1;
        if (((char)(&DAT_140061030)[uVar18 * 0x10] < cVar3) ||
           (((&DAT_140061030)[uVar18 * 0x10] == cVar3 &&
            ((char)(&DAT_140061031)[uVar18 * 0x10] < *(char *)((longlong)psVar19 + 1))))) break;
        uVar15 = uVar18;
        if (uVar18 == uVar17) goto LAB_140048ab9;
      }
      uVar17 = uVar18 + 1;
    } while (uVar15 != uVar17);
LAB_140048ab9:
    lVar16 = uVar17 * 0x10;
    if (((&DAT_140061030)[lVar16] == cVar3) &&
       (param_4 = &DAT_140061030 + lVar16,
       (&DAT_140061031)[lVar16] == *(char *)((longlong)psVar19 + 1))) {
      psVar19 = psVar19 + 1;
      *param_1 = (longlong)psVar19;
      if (uVar17 == 0xd) {
        lVar16 = param_1[0x61];
        bVar4 = *(byte *)((longlong)param_1 + 0x309);
        *(undefined1 *)(param_1 + 0x61) = 0;
        *(byte *)((longlong)param_1 + 0x309) = param_2 != (undefined1 *)0x0 | bVar4;
        ppuVar8 = FUN_1400383e0(param_1,param_2,psVar19,(undefined1 **)&UNK_140061100);
        if (ppuVar8 == (undefined1 **)0x0) {
          puVar10 = (undefined1 *)0x0;
        }
        else {
          if (param_2 != (undefined1 *)0x0) {
            *param_2 = 1;
          }
          plVar6 = (longlong *)param_1[0x266];
          param_2 = (undefined1 *)plVar6[1];
          plVar9 = plVar6;
          if (param_2 + -0xfd0 < (undefined1 *)0xfffffffffffff010) {
            uVar12 = 0x1000;
            plVar9 = malloc(0x1000);
            if (plVar9 == (longlong *)0x0) goto LAB_140048e0d;
            *plVar9 = (longlong)plVar6;
            plVar9[1] = 0;
            param_1[0x266] = (longlong)plVar9;
            param_2 = (undefined1 *)0x0;
          }
          plVar9[1] = (longlong)(param_2 + 0x20);
          puVar10 = (undefined1 *)((longlong)plVar9 + (longlong)param_2) + 0x10;
          *(undefined2 *)((longlong)(plVar9 + 3) + (longlong)param_2) = 0x4004;
          param_2[(longlong)plVar9 + 0x1a] = param_2[(longlong)plVar9 + 0x1a] & 0xf0 | 5;
          *(undefined ***)((longlong)(plVar9 + 2) + (longlong)param_2) = &PTR_FUN_1400636e0;
          *(undefined1 ***)((longlong)(plVar9 + 4) + (longlong)param_2) = ppuVar8;
        }
        *(byte *)((longlong)param_1 + 0x309) = bVar4;
        *(char *)(param_1 + 0x61) = (char)lVar16;
        return puVar10;
      }
      param_2 = (undefined1 *)(1L << ((byte)uVar17 & 0x3f));
      if ((0x7a400000000101a0U >> (uVar17 & 0x3f) & 1) != 0) {
        return (undefined1 *)0x0;
      }
      if ((((ulonglong)param_2 & 0x4800000180000) != 0) && (((&DAT_140061033)[lVar16] & 1) == 0)) {
        return (undefined1 *)0x0;
      }
      puVar7 = (&PTR_s_operator___140061038)[uVar17 * 2];
      uVar11 = FUN_14000f200((longlong)puVar7);
      plVar6 = (longlong *)param_1[0x266];
      lVar16 = plVar6[1];
      plVar9 = plVar6;
      if (0xfffffffffffff00f < lVar16 - 0xfd0U) {
LAB_140048db2:
        plVar9[1] = lVar16 + 0x20;
        *(undefined2 *)((longlong)plVar9 + lVar16 + 0x18) = 0x4008;
        *(byte *)((longlong)plVar9 + lVar16 + 0x1a) =
             *(byte *)((longlong)plVar9 + lVar16 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar9 + lVar16 + 0x10) = &PTR_FUN_140060de0;
        *(undefined **)((longlong)plVar9 + lVar16 + 0x20) = puVar7;
        *(undefined8 *)((longlong)plVar9 + lVar16 + 0x28) = uVar11;
        return (undefined1 *)((longlong)plVar9 + lVar16 + 0x10);
      }
      uVar12 = 0x1000;
      plVar9 = malloc(0x1000);
      if (plVar9 != (longlong *)0x0) {
        *plVar9 = (longlong)plVar6;
        plVar9[1] = 0;
        param_1[0x266] = (longlong)plVar9;
        lVar16 = 0;
        goto LAB_140048db2;
      }
      goto LAB_140048e0d;
    }
    if (*psVar19 == 0x696c) {
      psVar19 = psVar19 + 1;
      *param_1 = (longlong)psVar19;
      lVar16 = FUN_14003bb60(param_1);
      if (lVar16 == 0) {
        return (undefined1 *)0x0;
      }
      plVar6 = (longlong *)param_1[0x266];
      lVar13 = plVar6[1];
      plVar9 = plVar6;
      if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
        uVar12 = 0x1000;
        plVar9 = malloc(0x1000);
        if (plVar9 == (longlong *)0x0) goto LAB_140048e0d;
        *plVar9 = (longlong)plVar6;
        plVar9[1] = 0;
        param_1[0x266] = (longlong)plVar9;
        lVar13 = 0;
      }
      plVar9[1] = lVar13 + 0x20;
      lVar2 = (longlong)plVar9 + lVar13;
      *(undefined2 *)((longlong)plVar9 + lVar13 + 0x18) = 0x4014;
      *(byte *)((longlong)plVar9 + lVar13 + 0x1a) =
           *(byte *)((longlong)plVar9 + lVar13 + 0x1a) & 0xf0 | 5;
      ppuVar14 = &PTR_FUN_1400637a0;
      goto LAB_140048d15;
    }
  }
  if ((psVar19 != psVar5) && ((char)*psVar19 == 'v')) {
    psVar1 = (short *)((longlong)psVar19 + 1);
    *param_1 = (longlong)psVar1;
    if ((psVar5 != psVar1) && ((byte)(*(char *)psVar1 - 0x30U) < 10)) {
      psVar19 = psVar19 + 1;
      *param_1 = (longlong)psVar19;
      lVar16 = FUN_14003bb60(param_1);
      if (lVar16 != 0) {
        plVar6 = (longlong *)param_1[0x266];
        lVar13 = plVar6[1];
        plVar9 = plVar6;
        if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
          uVar12 = 0x1000;
          plVar9 = malloc(0x1000);
          if (plVar9 == (longlong *)0x0) {
LAB_140048e0d:
                    /* WARNING: Subroutine does not return */
            FUN_1400030f0(uVar12,param_2,psVar19,param_4);
          }
          *plVar9 = (longlong)plVar6;
          plVar9[1] = 0;
          param_1[0x266] = (longlong)plVar9;
          lVar13 = 0;
        }
        plVar9[1] = lVar13 + 0x20;
        lVar2 = (longlong)plVar9 + lVar13;
        *(undefined2 *)((longlong)plVar9 + lVar13 + 0x18) = 0x4004;
        *(byte *)((longlong)plVar9 + lVar13 + 0x1a) =
             *(byte *)((longlong)plVar9 + lVar13 + 0x1a) & 0xf0 | 5;
        ppuVar14 = &PTR_FUN_1400636e0;
LAB_140048d15:
        *(undefined ***)((longlong)plVar9 + lVar13 + 0x10) = ppuVar14;
        *(longlong *)((longlong)plVar9 + lVar13 + 0x20) = lVar16;
        return (undefined1 *)(lVar2 + 0x10);
      }
    }
  }
  return (undefined1 *)0x0;
}

