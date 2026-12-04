
longlong FUN_140043240(undefined8 *param_1,undefined8 param_2,ulonglong param_3,undefined1 **param_4
                      )

{
  longlong lVar1;
  char *pcVar2;
  short *psVar3;
  undefined8 *puVar4;
  longlong lVar5;
  char *pcVar6;
  undefined **ppuVar7;
  undefined1 **ppuVar8;
  longlong *plVar9;
  undefined8 *puVar10;
  short *psVar11;
  undefined8 uVar12;
  longlong lVar13;
  undefined8 *puVar14;
  undefined8 *puVar15;
  ulonglong uVar16;
  undefined1 uVar17;
  ulonglong uVar18;
  longlong *plVar19;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  ulonglong local_48;
  
  local_58 = 0;
  uStack_50 = 0;
  psVar3 = (short *)*param_1;
  psVar11 = (short *)param_1[1];
  puVar14 = (undefined8 *)((longlong)psVar11 - (longlong)psVar3);
  if ((undefined8 *)0x1 < puVar14) {
    if (*psVar3 == 0x5172) {
      psVar3 = psVar3 + 1;
      *param_1 = psVar3;
      uVar16 = (longlong)(param_1[3] - param_1[2]) >> 3;
      while ((psVar3 == psVar11 || ((char)*psVar3 != '_'))) {
        ppuVar8 = FUN_14003ae30(param_1,puVar14,param_3,param_4);
        if (ppuVar8 == (undefined1 **)0x0) {
          return 0;
        }
        puVar15 = (undefined8 *)param_1[3];
        if (puVar15 == (undefined8 *)param_1[4]) {
          puVar10 = (undefined8 *)param_1[2];
          uVar18 = (longlong)puVar15 - (longlong)puVar10;
          puVar14 = (undefined8 *)(uVar18 * 2);
          if (puVar10 == param_1 + 5) {
            puVar4 = malloc((size_t)puVar14);
            if (puVar4 == (undefined8 *)0x0) goto LAB_14004373f;
            param_3 = uVar18;
            FUN_140012980(puVar4,puVar10,uVar18);
            param_1[2] = puVar4;
            puVar14 = puVar10;
          }
          else {
            puVar4 = realloc(puVar10,(size_t)puVar14);
            param_1[2] = puVar4;
            if (puVar4 == (undefined8 *)0x0) goto LAB_14004373f;
          }
          puVar15 = (undefined8 *)((longlong)puVar4 + uVar18);
          param_1[4] = puVar4 + ((longlong)uVar18 >> 2);
        }
        param_1[3] = puVar15 + 1;
        *puVar15 = ppuVar8;
        psVar11 = (short *)param_1[1];
        psVar3 = (short *)*param_1;
      }
      *param_1 = (char *)((longlong)psVar3 + 1);
      puVar14 = param_1;
      FUN_14003d370(&local_58,(longlong)param_1,uVar16,param_4);
      psVar3 = (short *)*param_1;
      if (psVar3 != (short *)param_1[1]) {
LAB_14004339a:
        local_48 = (longlong)(param_1[3] - param_1[2]) >> 3;
        do {
          if ((char)*psVar3 == 'X') {
            *param_1 = (char *)((longlong)psVar3 + 1);
            lVar5 = FUN_1400402c0(param_1);
            if (lVar5 == 0) {
              return 0;
            }
            pcVar6 = (char *)*param_1;
            pcVar2 = (char *)param_1[1];
            if ((pcVar6 == pcVar2) || (*pcVar6 != 'N')) {
              uVar17 = 0;
              if (pcVar6 != pcVar2) goto LAB_1400434b8;
LAB_1400434e0:
              ppuVar8 = (undefined1 **)0x0;
            }
            else {
              pcVar6 = pcVar6 + 1;
              *param_1 = pcVar6;
              uVar17 = 1;
              if (pcVar6 == pcVar2) goto LAB_1400434e0;
LAB_1400434b8:
              if (*pcVar6 != 'R') goto LAB_1400434e0;
              *param_1 = pcVar6 + 1;
              puVar14 = (undefined8 *)0x0;
              ppuVar8 = FUN_14003c760(param_1,(undefined1 *)0x0,uVar16,param_4);
              if (ppuVar8 == (undefined1 **)0x0) {
                return 0;
              }
            }
            plVar19 = (longlong *)param_1[0x266];
            lVar13 = plVar19[1];
            plVar9 = plVar19;
            if (lVar13 - 0xfc0U < 0xfffffffffffff010) {
              uVar12 = 0x1000;
              plVar9 = malloc(0x1000);
              if (plVar9 == (longlong *)0x0) goto LAB_140043744;
              *plVar9 = (longlong)plVar19;
              plVar9[1] = 0;
              param_1[0x266] = plVar9;
              lVar13 = 0;
            }
            plVar9[1] = lVar13 + 0x30;
            lVar1 = (longlong)plVar9 + lVar13;
            *(undefined2 *)((longlong)plVar9 + lVar13 + 0x18) = 0x4054;
            *(byte *)((longlong)plVar9 + lVar13 + 0x1a) =
                 *(byte *)((longlong)plVar9 + lVar13 + 0x1a) & 0xf0 | 5;
            *(undefined ***)((longlong)plVar9 + lVar13 + 0x10) = &PTR_FUN_140066038;
            *(longlong *)((longlong)plVar9 + lVar13 + 0x20) = lVar5;
            *(undefined1 *)((longlong)plVar9 + lVar13 + 0x28) = uVar17;
            *(undefined1 ***)((longlong)plVar9 + lVar13 + 0x30) = ppuVar8;
          }
          else {
            if ((char)*psVar3 == 'T') {
              *param_1 = (char *)((longlong)psVar3 + 1);
              ppuVar8 = FUN_14003ae30(param_1,puVar14,uVar16,param_4);
              if (ppuVar8 == (undefined1 **)0x0) {
                return 0;
              }
              plVar19 = (longlong *)param_1[0x266];
              lVar5 = plVar19[1];
              plVar9 = plVar19;
              if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
                uVar12 = 0x1000;
                plVar9 = malloc(0x1000);
                if (plVar9 == (longlong *)0x0) goto LAB_140043744;
                *plVar9 = (longlong)plVar19;
                plVar9[1] = 0;
                param_1[0x266] = plVar9;
                lVar5 = 0;
              }
              plVar9[1] = lVar5 + 0x20;
              lVar1 = (longlong)plVar9 + lVar5;
              *(undefined2 *)((longlong)plVar9 + lVar5 + 0x18) = 0x4055;
              *(byte *)((longlong)plVar9 + lVar5 + 0x1a) =
                   *(byte *)((longlong)plVar9 + lVar5 + 0x1a) & 0xf0 | 5;
              ppuVar7 = &PTR_FUN_1400660f0;
            }
            else {
              if ((char)*psVar3 != 'Q') {
                return 0;
              }
              *param_1 = (char *)((longlong)psVar3 + 1);
              ppuVar8 = (undefined1 **)FUN_1400402c0(param_1);
              if (ppuVar8 == (undefined1 **)0x0) {
                return 0;
              }
              plVar19 = (longlong *)param_1[0x266];
              lVar5 = plVar19[1];
              plVar9 = plVar19;
              if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
                uVar12 = 0x1000;
                plVar9 = malloc(0x1000);
                if (plVar9 == (longlong *)0x0) goto LAB_140043744;
                *plVar9 = (longlong)plVar19;
                plVar9[1] = 0;
                param_1[0x266] = plVar9;
                lVar5 = 0;
              }
              plVar9[1] = lVar5 + 0x20;
              lVar1 = (longlong)plVar9 + lVar5;
              *(undefined2 *)((longlong)plVar9 + lVar5 + 0x18) = 0x4056;
              *(byte *)((longlong)plVar9 + lVar5 + 0x1a) =
                   *(byte *)((longlong)plVar9 + lVar5 + 0x1a) & 0xf0 | 5;
              ppuVar7 = &PTR_FUN_1400661a8;
            }
            *(undefined ***)((longlong)plVar9 + lVar5 + 0x10) = ppuVar7;
            *(undefined1 ***)((longlong)plVar9 + lVar5 + 0x20) = ppuVar8;
          }
          plVar19 = (longlong *)param_1[3];
          if (plVar19 == (longlong *)param_1[4]) {
            puVar14 = (undefined8 *)param_1[2];
            uVar18 = (longlong)plVar19 - (longlong)puVar14;
            puVar15 = (undefined8 *)(uVar18 * 2);
            if (puVar14 == param_1 + 5) {
              puVar10 = malloc((size_t)puVar15);
              if (puVar10 == (undefined8 *)0x0) {
LAB_14004373f:
                    /* WARNING: Subroutine does not return */
                abort();
              }
              uVar16 = uVar18;
              FUN_140012980(puVar10,puVar14,uVar18);
              param_1[2] = puVar10;
            }
            else {
              puVar10 = realloc(puVar14,(size_t)puVar15);
              param_1[2] = puVar10;
              puVar14 = puVar15;
              if (puVar10 == (undefined8 *)0x0) goto LAB_14004373f;
            }
            plVar19 = (longlong *)((longlong)puVar10 + uVar18);
            param_1[4] = puVar10 + ((longlong)uVar18 >> 2);
          }
          param_1[3] = plVar19 + 1;
          *plVar19 = lVar1 + 0x10;
          psVar3 = (short *)*param_1;
          if ((psVar3 != (short *)param_1[1]) && ((char)*psVar3 == 'E')) {
            *param_1 = (char *)((longlong)psVar3 + 1);
            puVar14 = param_1;
            uVar16 = local_48;
            FUN_14003d370(&local_68,(longlong)param_1,local_48,param_4);
            plVar19 = (longlong *)param_1[0x266];
            lVar5 = plVar19[1];
            plVar9 = plVar19;
            if (lVar5 - 0xfc0U < 0xfffffffffffff010) {
              uVar12 = 0x1000;
              plVar9 = malloc(0x1000);
              if (plVar9 == (longlong *)0x0) {
LAB_140043744:
                    /* WARNING: Subroutine does not return */
                FUN_140005b00(uVar12,puVar14,uVar16,param_4);
              }
              *plVar9 = (longlong)plVar19;
              plVar9[1] = 0;
              param_1[0x266] = plVar9;
              lVar5 = 0;
            }
            plVar9[1] = lVar5 + 0x30;
            *(undefined2 *)((longlong)plVar9 + lVar5 + 0x18) = 0x4053;
            *(byte *)((longlong)plVar9 + lVar5 + 0x1a) =
                 *(byte *)((longlong)plVar9 + lVar5 + 0x1a) & 0xf0 | 5;
            *(undefined ***)((longlong)plVar9 + lVar5 + 0x10) = &PTR_FUN_140066258;
            puVar14 = (undefined8 *)((longlong)plVar9 + lVar5 + 0x20);
            *puVar14 = local_58;
            puVar14[1] = uStack_50;
            puVar14 = (undefined8 *)((longlong)plVar9 + lVar5 + 0x30);
            *puVar14 = local_68;
            puVar14[1] = uStack_60;
            return (longlong)plVar9 + lVar5 + 0x10;
          }
          if (psVar3 == (short *)param_1[1]) {
            return 0;
          }
        } while( true );
      }
    }
    else if (*psVar3 == 0x7172) {
      psVar3 = psVar3 + 1;
      *param_1 = psVar3;
      uVar16 = param_3;
      if (psVar3 != psVar11) goto LAB_14004339a;
    }
  }
  return 0;
}

