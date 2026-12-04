
longlong FUN_14004ed20(longlong *param_1,undefined8 param_2,ulonglong param_3,undefined1 **param_4)

{
  byte *pbVar1;
  char *pcVar2;
  byte bVar3;
  short *psVar4;
  byte *pbVar5;
  longlong *plVar6;
  char *pcVar7;
  longlong *plVar8;
  longlong lVar9;
  undefined1 **ppuVar10;
  undefined8 uVar11;
  longlong lVar12;
  byte *pbVar13;
  char *pcVar14;
  byte *pbVar15;
  undefined1 **local_38;
  char *local_30;
  
  psVar4 = (short *)*param_1;
  pbVar5 = (byte *)param_1[1];
  if ((1 < (ulonglong)((longlong)pbVar5 - (longlong)psVar4)) && (*psVar4 == 0x7644)) {
    pbVar1 = (byte *)(psVar4 + 1);
    *param_1 = (longlong)pbVar1;
    if (pbVar5 != pbVar1) {
      bVar3 = *pbVar1;
      pcVar14 = (char *)(ulonglong)bVar3;
      if ('0' < (char)bVar3) {
        if (bVar3 < 0x3a) {
          pbVar15 = (byte *)(psVar4 + 1);
          pbVar13 = pbVar1;
          do {
            param_3 = (ulonglong)((int)(char)*pbVar13 - 0x30U);
            if (9 < (int)(char)*pbVar13 - 0x30U) goto LAB_14004edb1;
            pbVar13 = pbVar13 + 1;
            *param_1 = (longlong)pbVar13;
            pbVar15 = pbVar15 + 1;
          } while (pbVar13 != pbVar5);
          pbVar15 = pbVar5;
LAB_14004edb1:
          plVar6 = (longlong *)param_1[0x266];
          pcVar14 = (char *)plVar6[1];
          plVar8 = plVar6;
          if ((char *)0xfffffffffffff00f < pcVar14 + -0xfd0) {
LAB_14004edf8:
            plVar8[1] = (longlong)(pcVar14 + 0x20);
            local_30 = (char *)((longlong)plVar8 + (longlong)pcVar14) + 0x10;
            ((char *)((longlong)(plVar8 + 3) + (longlong)pcVar14))[0] = '\b';
            ((char *)((longlong)(plVar8 + 3) + (longlong)pcVar14))[1] = '@';
            pcVar14[(longlong)plVar8 + 0x1a] = pcVar14[(longlong)plVar8 + 0x1a] & 0xf0U | 5;
            *(undefined ***)((longlong)(plVar8 + 2) + (longlong)pcVar14) = &PTR_FUN_140063e40;
            *(byte **)((longlong)(plVar8 + 4) + (longlong)pcVar14) = pbVar1;
            *(longlong *)((longlong)(plVar8 + 5) + (longlong)pcVar14) =
                 (longlong)pbVar15 - (longlong)pbVar1;
            pcVar14 = (char *)*param_1;
            pcVar7 = (char *)param_1[1];
            if (pcVar14 == pcVar7) {
              return 0;
            }
            if (*pcVar14 != '_') {
              return 0;
            }
            pcVar2 = pcVar14 + 1;
            *param_1 = (longlong)pcVar2;
            if ((pcVar2 != pcVar7) && (*pcVar2 == 'p')) {
              *param_1 = (longlong)(pcVar14 + 2);
              lVar9 = FUN_140050480((longlong)param_1,&local_30,pcVar2,param_4);
              return lVar9;
            }
            local_38 = FUN_14003ae30(param_1,pcVar7,pcVar2,param_4);
            if (local_38 == (undefined1 **)0x0) {
              return 0;
            }
            lVar9 = FUN_140050520((longlong)param_1,&local_38,&local_30,param_4);
            return lVar9;
          }
          uVar11 = 0x1000;
          plVar8 = malloc(0x1000);
          if (plVar8 != (longlong *)0x0) {
            *plVar8 = (longlong)plVar6;
            plVar8[1] = 0;
            param_1[0x266] = (longlong)plVar8;
            pcVar14 = (char *)0x0;
            goto LAB_14004edf8;
          }
          goto LAB_14004f023;
        }
        if (bVar3 == 0x5f) {
          *param_1 = (longlong)psVar4 + 3;
          ppuVar10 = FUN_14003ae30(param_1,0x5f,param_3,param_4);
          if (ppuVar10 == (undefined1 **)0x0) {
            return 0;
          }
          plVar6 = (longlong *)param_1[0x266];
          lVar9 = plVar6[1];
          plVar8 = plVar6;
          if (lVar9 - 0xfd0U < 0xfffffffffffff010) {
            uVar11 = 0x1000;
            plVar8 = malloc(0x1000);
            if (plVar8 == (longlong *)0x0) goto LAB_14004f023;
            *plVar8 = (longlong)plVar6;
            plVar8[1] = 0;
            param_1[0x266] = (longlong)plVar8;
            lVar9 = 0;
          }
          plVar8[1] = lVar9 + 0x20;
          *(undefined2 *)((longlong)plVar8 + lVar9 + 0x18) = 0x401d;
          *(byte *)((longlong)plVar8 + lVar9 + 0x1a) =
               *(byte *)((longlong)plVar8 + lVar9 + 0x1a) & 0xf0 | 5;
          *(undefined ***)((longlong)plVar8 + lVar9 + 0x10) = &PTR_FUN_140068140;
          *(undefined1 ***)((longlong)plVar8 + lVar9 + 0x20) = ppuVar10;
          *(undefined8 *)((longlong)plVar8 + lVar9 + 0x28) = 0;
          return (longlong)plVar8 + lVar9 + 0x10;
        }
      }
    }
    lVar9 = FUN_1400402c0();
    if (((lVar9 != 0) && (pcVar14 = (char *)*param_1, pcVar14 != (char *)param_1[1])) &&
       (*pcVar14 == '_')) {
      pcVar14 = pcVar14 + 1;
      *param_1 = (longlong)pcVar14;
      ppuVar10 = FUN_14003ae30(param_1,pcVar14,param_3,param_4);
      if (ppuVar10 != (undefined1 **)0x0) {
        plVar6 = (longlong *)param_1[0x266];
        lVar12 = plVar6[1];
        plVar8 = plVar6;
        if (lVar12 - 0xfd0U < 0xfffffffffffff010) {
          uVar11 = 0x1000;
          plVar8 = malloc(0x1000);
          if (plVar8 == (longlong *)0x0) {
LAB_14004f023:
                    /* WARNING: Subroutine does not return */
            FUN_140005b00(uVar11,pcVar14,param_3,param_4);
          }
          *plVar8 = (longlong)plVar6;
          plVar8[1] = 0;
          param_1[0x266] = (longlong)plVar8;
          lVar12 = 0;
        }
        plVar8[1] = lVar12 + 0x20;
        *(undefined2 *)((longlong)plVar8 + lVar12 + 0x18) = 0x401d;
        *(byte *)((longlong)plVar8 + lVar12 + 0x1a) =
             *(byte *)((longlong)plVar8 + lVar12 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar8 + lVar12 + 0x10) = &PTR_FUN_140068140;
        *(undefined1 ***)((longlong)plVar8 + lVar12 + 0x20) = ppuVar10;
        *(longlong *)((longlong)plVar8 + lVar12 + 0x28) = lVar9;
        return (longlong)plVar8 + lVar12 + 0x10;
      }
    }
  }
  return 0;
}

