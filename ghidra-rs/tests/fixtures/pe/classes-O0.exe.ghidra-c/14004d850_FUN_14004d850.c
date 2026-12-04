
longlong FUN_14004d850(longlong *param_1,undefined8 param_2,longlong param_3,undefined1 **param_4)

{
  char *pcVar1;
  short *psVar2;
  undefined1 **ppuVar3;
  undefined8 *puVar4;
  longlong *plVar5;
  short *psVar6;
  longlong lVar7;
  longlong lVar8;
  undefined8 uVar9;
  longlong *plVar10;
  longlong *plVar11;
  undefined1 uVar12;
  ulonglong uVar13;
  longlong lVar14;
  uint uVar15;
  undefined8 *puVar16;
  ulonglong uVar17;
  undefined8 local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  undefined8 uStack_58;
  longlong local_50;
  undefined1 **local_48;
  
  psVar2 = (short *)*param_1;
  psVar6 = (short *)param_1[1];
  uVar15 = 0;
  if ((psVar2 != psVar6) && ((char)*psVar2 == 'r')) {
    psVar2 = (short *)((longlong)psVar2 + 1);
    *param_1 = (longlong)psVar2;
    uVar15 = 4;
  }
  if ((psVar2 != psVar6) && ((char)*psVar2 == 'V')) {
    psVar2 = (short *)((longlong)psVar2 + 1);
    *param_1 = (longlong)psVar2;
    uVar15 = uVar15 | 2;
  }
  if ((psVar2 != psVar6) && ((char)*psVar2 == 'K')) {
    psVar2 = (short *)((longlong)psVar2 + 1);
    *param_1 = (longlong)psVar2;
    uVar15 = uVar15 | 1;
  }
  plVar10 = (longlong *)((longlong)psVar6 - (longlong)psVar2);
  uVar13 = param_3;
  if ((longlong *)0x1 < plVar10) {
    if (*psVar2 == 0x6f44) {
      *param_1 = (longlong)(psVar2 + 1);
      plVar11 = (longlong *)param_1[0x266];
      lVar7 = plVar11[1];
      plVar5 = plVar11;
      if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
        uVar9 = 0x1000;
        plVar5 = malloc(0x1000);
        if (plVar5 == (longlong *)0x0) {
LAB_14004dde4:
                    /* WARNING: Subroutine does not return */
          FUN_140005b00(uVar9,plVar10,param_3,param_4);
        }
        *plVar5 = (longlong)plVar11;
        plVar5[1] = 0;
        param_1[0x266] = (longlong)plVar5;
        lVar7 = 0;
        uVar13 = param_3;
      }
      plVar5[1] = lVar7 + 0x20;
      lVar14 = (longlong)plVar5 + lVar7 + 0x10;
      *(undefined2 *)((longlong)plVar5 + lVar7 + 0x18) = 0x4008;
      *(byte *)((longlong)plVar5 + lVar7 + 0x1a) =
           *(byte *)((longlong)plVar5 + lVar7 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar5 + lVar7 + 0x10) = &PTR_FUN_140063e40;
      *(char **)((longlong)plVar5 + lVar7 + 0x20) = "noexcept";
      *(undefined8 *)((longlong)plVar5 + lVar7 + 0x28) = 8;
      goto LAB_14004da3b;
    }
    if (*psVar2 == 0x4f44) {
      *param_1 = (longlong)(psVar2 + 1);
      lVar7 = FUN_1400402c0(param_1);
      if (lVar7 == 0) {
        return 0;
      }
      pcVar1 = (char *)*param_1;
      if (pcVar1 == (char *)param_1[1]) {
        return 0;
      }
      if (*pcVar1 != 'E') {
        return 0;
      }
      *param_1 = (longlong)(pcVar1 + 1);
      plVar11 = (longlong *)param_1[0x266];
      lVar8 = plVar11[1];
      plVar10 = (longlong *)(lVar8 - 0xfd0);
      plVar5 = plVar11;
      uVar13 = param_3;
      if (plVar10 < (longlong *)0xfffffffffffff010) {
        uVar9 = 0x1000;
        plVar5 = malloc(0x1000);
        if (plVar5 == (longlong *)0x0) goto LAB_14004dde4;
        *plVar5 = (longlong)plVar11;
        plVar5[1] = 0;
        param_1[0x266] = (longlong)plVar5;
        lVar8 = 0;
        uVar13 = param_3;
      }
      plVar5[1] = lVar8 + 0x20;
      lVar14 = (longlong)plVar5 + lVar8 + 0x10;
      *(undefined2 *)((longlong)plVar5 + lVar8 + 0x18) = 0x4011;
      *(byte *)((longlong)plVar5 + lVar8 + 0x1a) =
           *(byte *)((longlong)plVar5 + lVar8 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar5 + lVar8 + 0x10) = &PTR_FUN_140067980;
      *(longlong *)((longlong)plVar5 + lVar8 + 0x20) = lVar7;
      goto LAB_14004da3b;
    }
    if (*psVar2 == 0x7744) {
      psVar2 = psVar2 + 1;
      *param_1 = (longlong)psVar2;
      uVar13 = param_1[3] - param_1[2] >> 3;
      while ((psVar2 == psVar6 || ((char)*psVar2 != 'E'))) {
        ppuVar3 = FUN_14003ae30(param_1,plVar10,param_3,param_4);
        if (ppuVar3 == (undefined1 **)0x0) {
          return 0;
        }
        puVar16 = (undefined8 *)param_1[3];
        if (puVar16 == (undefined8 *)param_1[4]) {
          plVar11 = (longlong *)param_1[2];
          uVar17 = (longlong)puVar16 - (longlong)plVar11;
          plVar10 = (longlong *)(uVar17 * 2);
          if (plVar11 == param_1 + 5) {
            puVar4 = malloc((size_t)plVar10);
            if (puVar4 == (undefined8 *)0x0) goto LAB_14004dddf;
            param_3 = uVar17;
            FUN_140012980(puVar4,plVar11,uVar17);
            param_1[2] = (longlong)puVar4;
            plVar10 = plVar11;
          }
          else {
            puVar4 = realloc(plVar11,(size_t)plVar10);
            param_1[2] = (longlong)puVar4;
            if (puVar4 == (undefined8 *)0x0) goto LAB_14004dddf;
          }
          puVar16 = (undefined8 *)((longlong)puVar4 + uVar17);
          param_1[4] = (longlong)(puVar4 + ((longlong)uVar17 >> 2));
        }
        param_1[3] = (longlong)(puVar16 + 1);
        *puVar16 = ppuVar3;
        psVar6 = (short *)param_1[1];
        psVar2 = (short *)*param_1;
      }
      *param_1 = (longlong)((longlong)psVar2 + 1);
      plVar10 = param_1;
      FUN_14003d370(&local_70,(longlong)param_1,uVar13,param_4);
      plVar11 = (longlong *)param_1[0x266];
      lVar7 = plVar11[1];
      plVar5 = plVar11;
      if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
        uVar9 = 0x1000;
        plVar5 = malloc(0x1000);
        param_3 = uVar13;
        if (plVar5 == (longlong *)0x0) goto LAB_14004dde4;
        *plVar5 = (longlong)plVar11;
        plVar5[1] = 0;
        param_1[0x266] = (longlong)plVar5;
        lVar7 = 0;
      }
      plVar5[1] = lVar7 + 0x20;
      lVar14 = (longlong)plVar5 + lVar7 + 0x10;
      *(undefined2 *)((longlong)plVar5 + lVar7 + 0x18) = 0x4012;
      *(byte *)((longlong)plVar5 + lVar7 + 0x1a) =
           *(byte *)((longlong)plVar5 + lVar7 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar5 + lVar7 + 0x10) = &PTR_FUN_140067a30;
      puVar16 = (undefined8 *)((longlong)plVar5 + lVar7 + 0x20);
      *puVar16 = local_70;
      puVar16[1] = uStack_68;
      goto LAB_14004da3b;
    }
  }
  lVar14 = 0;
LAB_14004da3b:
  plVar10 = (longlong *)*param_1;
  plVar11 = (longlong *)param_1[1];
  if ((1 < (ulonglong)((longlong)plVar11 - (longlong)plVar10)) && ((short)*plVar10 == 0x7844)) {
    plVar10 = (longlong *)((longlong)plVar10 + 2);
    *param_1 = (longlong)plVar10;
  }
  if ((plVar10 != plVar11) && ((char)*plVar10 == 'F')) {
    plVar5 = (longlong *)((longlong)plVar10 + 1);
    *param_1 = (longlong)plVar5;
    if ((plVar5 != plVar11) && (*(char *)plVar5 == 'Y')) {
      *param_1 = (longlong)((longlong)plVar10 + 2);
    }
    local_48 = FUN_14003ae30(param_1,plVar5,uVar13,param_4);
    if (local_48 != (undefined1 **)0x0) {
      param_3 = param_1[3] - param_1[2] >> 3;
      local_50 = lVar14;
      do {
        while( true ) {
          psVar6 = (short *)*param_1;
          if (psVar6 != (short *)param_1[1]) break;
LAB_14004db10:
          if (1 < (ulonglong)(param_1[1] - (longlong)psVar6)) {
            lVar7 = 2;
            if (*psVar6 == 0x4552) {
              uVar12 = 1;
              goto LAB_14004dd2c;
            }
            if (*psVar6 == 0x454f) {
              uVar12 = 2;
              goto LAB_14004dd2c;
            }
          }
          ppuVar3 = FUN_14003ae30(param_1,plVar5,uVar13,param_4);
          if (ppuVar3 == (undefined1 **)0x0) {
            return 0;
          }
          puVar16 = (undefined8 *)param_1[3];
          if (puVar16 == (undefined8 *)param_1[4]) {
            plVar10 = (longlong *)param_1[2];
            uVar17 = (longlong)puVar16 - (longlong)plVar10;
            plVar5 = (longlong *)(uVar17 * 2);
            if (plVar10 == param_1 + 5) {
              puVar4 = malloc((size_t)plVar5);
              if (puVar4 == (undefined8 *)0x0) {
LAB_14004dddf:
                    /* WARNING: Subroutine does not return */
                abort();
              }
              uVar13 = uVar17;
              FUN_140012980(puVar4,plVar10,uVar17);
              param_1[2] = (longlong)puVar4;
              plVar5 = plVar10;
            }
            else {
              puVar4 = realloc(plVar10,(size_t)plVar5);
              param_1[2] = (longlong)puVar4;
              if (puVar4 == (undefined8 *)0x0) goto LAB_14004dddf;
            }
            puVar16 = (undefined8 *)((longlong)puVar4 + uVar17);
            param_1[4] = (longlong)(puVar4 + ((longlong)uVar17 >> 2));
          }
          param_1[3] = (longlong)(puVar16 + 1);
          *puVar16 = ppuVar3;
        }
        if ((char)*psVar6 == 'E') goto LAB_14004dc7f;
        if ((char)*psVar6 != 'v') goto LAB_14004db10;
        *param_1 = (longlong)((longlong)psVar6 + 1);
      } while( true );
    }
  }
  return 0;
LAB_14004dc7f:
  lVar7 = 1;
  uVar12 = 0;
LAB_14004dd2c:
  *param_1 = (longlong)((longlong)psVar6 + lVar7);
  plVar10 = param_1;
  FUN_14003d370(&local_60,(longlong)param_1,param_3,param_4);
  plVar11 = (longlong *)param_1[0x266];
  lVar7 = plVar11[1];
  plVar5 = plVar11;
  if (lVar7 - 0xfb0U < 0xfffffffffffff010) {
    uVar9 = 0x1000;
    plVar5 = malloc(0x1000);
    if (plVar5 == (longlong *)0x0) goto LAB_14004dde4;
    *plVar5 = (longlong)plVar11;
    plVar5[1] = 0;
    param_1[0x266] = (longlong)plVar5;
    lVar7 = 0;
  }
  plVar5[1] = lVar7 + 0x40;
  *(undefined2 *)((longlong)plVar5 + lVar7 + 0x18) = 0x10;
  *(byte *)((longlong)plVar5 + lVar7 + 0x1a) = *(byte *)((longlong)plVar5 + lVar7 + 0x1a) & 0xf0 | 1
  ;
  *(undefined ***)((longlong)plVar5 + lVar7 + 0x10) = &PTR_FUN_140067ae8;
  *(undefined1 ***)((longlong)plVar5 + lVar7 + 0x20) = local_48;
  puVar16 = (undefined8 *)((longlong)plVar5 + lVar7 + 0x28);
  *puVar16 = local_60;
  puVar16[1] = uStack_58;
  *(uint *)((longlong)plVar5 + lVar7 + 0x38) = uVar15;
  *(undefined1 *)((longlong)plVar5 + lVar7 + 0x3c) = uVar12;
  *(longlong *)((longlong)plVar5 + lVar7 + 0x40) = local_50;
  return (longlong)plVar5 + lVar7 + 0x10;
}

