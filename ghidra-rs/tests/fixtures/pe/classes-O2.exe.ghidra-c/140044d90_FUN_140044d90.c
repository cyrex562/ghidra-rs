
longlong FUN_140044d90(longlong *param_1,undefined8 param_2,longlong param_3,undefined1 **param_4)

{
  undefined1 uVar1;
  short *psVar2;
  longlong lVar3;
  undefined8 uVar4;
  undefined1 **ppuVar5;
  undefined8 *puVar6;
  char *pcVar7;
  longlong *plVar8;
  longlong *plVar9;
  undefined8 uVar10;
  longlong lVar11;
  longlong *plVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  bool bVar15;
  undefined8 local_e0;
  undefined8 uStack_d8;
  longlong *local_d0;
  longlong local_c8;
  undefined8 *local_c0;
  undefined8 *local_b8;
  undefined8 *local_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 local_60;
  longlong *local_58;
  undefined8 *local_50;
  longlong local_48;
  
  local_50 = &local_68;
  psVar2 = (short *)*param_1;
  if ((ulonglong)(param_1[1] - (longlong)psVar2) < 2) {
    return 0;
  }
  local_68 = param_2;
  local_58 = param_1;
  if (*psVar2 == 0x7954) {
    *param_1 = (longlong)(psVar2 + 1);
    plVar12 = (longlong *)0x0;
    uVar4 = FUN_1400456c0((longlong *)&local_58,0,param_3,param_4);
    plVar9 = (longlong *)param_1[0x266];
    lVar3 = plVar9[1];
    plVar8 = plVar9;
    if (lVar3 - 0xfd0U < 0xfffffffffffff010) {
      uVar10 = 0x1000;
      plVar8 = malloc(0x1000);
      if (plVar8 == (longlong *)0x0) {
LAB_14004535d:
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar10,plVar12,param_3,param_4);
      }
      *plVar8 = (longlong)plVar9;
      plVar8[1] = 0;
      param_1[0x266] = (longlong)plVar8;
      lVar3 = 0;
    }
    plVar8[1] = lVar3 + 0x20;
    *(undefined2 *)((longlong)plVar8 + lVar3 + 0x18) = 0x23;
    *(byte *)((longlong)plVar8 + lVar3 + 0x1a) =
         *(byte *)((longlong)plVar8 + lVar3 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar8 + lVar3 + 0x10) = &PTR_FUN_140062508;
    *(undefined8 *)((longlong)plVar8 + lVar3 + 0x20) = uVar4;
    return (longlong)plVar8 + lVar3 + 0x10;
  }
  if (*psVar2 == 0x6b54) {
    *param_1 = (longlong)(psVar2 + 1);
    uVar1 = *(undefined1 *)((longlong)param_1 + 0x30a);
    *(undefined1 *)((longlong)param_1 + 0x30a) = 1;
    ppuVar5 = FUN_140039d10(param_1,(undefined1 *)0x0,param_3,param_4);
    if (ppuVar5 == (undefined1 **)0x0) {
      *(undefined1 *)((longlong)param_1 + 0x30a) = uVar1;
      return 0;
    }
    plVar12 = (longlong *)0x0;
    uVar4 = FUN_1400456c0((longlong *)&local_58,0,param_3,param_4);
    plVar9 = (longlong *)param_1[0x266];
    lVar3 = plVar9[1];
    plVar8 = plVar9;
    if (lVar3 - 0xfd0U < 0xfffffffffffff010) {
      uVar10 = 0x1000;
      plVar8 = malloc(0x1000);
      if (plVar8 == (longlong *)0x0) goto LAB_14004535d;
      *plVar8 = (longlong)plVar9;
      plVar8[1] = 0;
      param_1[0x266] = (longlong)plVar8;
      lVar3 = 0;
    }
    plVar8[1] = lVar3 + 0x20;
    *(undefined2 *)((longlong)plVar8 + lVar3 + 0x18) = 0x24;
    *(byte *)((longlong)plVar8 + lVar3 + 0x1a) =
         *(byte *)((longlong)plVar8 + lVar3 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar8 + lVar3 + 0x10) = &PTR_FUN_1400625c8;
    *(undefined1 ***)((longlong)plVar8 + lVar3 + 0x20) = ppuVar5;
    *(undefined8 *)((longlong)plVar8 + lVar3 + 0x28) = uVar4;
    *(undefined1 *)((longlong)param_1 + 0x30a) = uVar1;
    return (longlong)plVar8 + lVar3 + 0x10;
  }
  if (*psVar2 == 0x6e54) {
    *param_1 = (longlong)(psVar2 + 1);
    plVar12 = (longlong *)0x1;
    uVar4 = FUN_1400456c0((longlong *)&local_58,1,param_3,param_4);
    ppuVar5 = FUN_1400383e0(param_1,plVar12,param_3,param_4);
    if (ppuVar5 != (undefined1 **)0x0) {
      plVar9 = (longlong *)param_1[0x266];
      lVar3 = plVar9[1];
      plVar8 = plVar9;
      if (lVar3 - 0xfd0U < 0xfffffffffffff010) {
        uVar10 = 0x1000;
        plVar8 = malloc(0x1000);
        if (plVar8 == (longlong *)0x0) goto LAB_14004535d;
        *plVar8 = (longlong)plVar9;
        plVar8[1] = 0;
        param_1[0x266] = (longlong)plVar8;
        lVar3 = 0;
      }
      plVar8[1] = lVar3 + 0x20;
      *(undefined2 *)((longlong)plVar8 + lVar3 + 0x18) = 0x25;
      *(byte *)((longlong)plVar8 + lVar3 + 0x1a) =
           *(byte *)((longlong)plVar8 + lVar3 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar8 + lVar3 + 0x10) = &PTR_FUN_140062688;
      *(undefined8 *)((longlong)plVar8 + lVar3 + 0x20) = uVar4;
      *(undefined1 ***)((longlong)plVar8 + lVar3 + 0x28) = ppuVar5;
      return (longlong)plVar8 + lVar3 + 0x10;
    }
  }
  else {
    if (*psVar2 == 0x7454) {
      *param_1 = (longlong)(psVar2 + 1);
      local_60 = FUN_1400456c0((longlong *)&local_58,2,param_3,param_4);
      lVar3 = param_1[3];
      lVar11 = param_1[2];
      plVar12 = (longlong *)param_1[0x53];
      plVar9 = (longlong *)param_1[0x54];
      uVar14 = (longlong)plVar9 - (longlong)plVar12;
      local_c8 = (longlong)uVar14 >> 3;
      local_c0 = &local_a8;
      local_b0 = &local_68;
      local_a8 = 0;
      uStack_a0 = 0;
      local_98 = 0;
      uStack_90 = 0;
      local_88 = 0;
      uStack_80 = 0;
      local_78 = 0;
      uStack_70 = 0;
      uVar13 = param_3;
      local_d0 = param_1;
      local_b8 = local_c0;
      if (plVar9 == (longlong *)param_1[0x55]) {
        if (plVar12 == param_1 + 0x56) {
          puVar6 = malloc(uVar14 * 2);
          if (puVar6 == (undefined8 *)0x0) goto LAB_140045358;
          param_3 = uVar14;
          FUN_14000ff70(puVar6,plVar12,uVar14);
          param_1[0x53] = (longlong)puVar6;
        }
        else {
          puVar6 = realloc(plVar12,uVar14 * 2);
          param_1[0x53] = (longlong)puVar6;
          if (puVar6 == (undefined8 *)0x0) {
LAB_140045358:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        plVar9 = (longlong *)((longlong)puVar6 + uVar14);
        param_1[0x55] = (longlong)(puVar6 + ((longlong)uVar14 >> 2));
        uVar13 = param_3;
      }
      param_3 = lVar3 - lVar11 >> 3;
      param_1[0x54] = (longlong)(plVar9 + 1);
      *plVar9 = (longlong)&local_c0;
      pcVar7 = (char *)*param_1;
      bVar15 = pcVar7 == (char *)param_1[1];
      local_48 = 0;
      do {
        if ((!bVar15) && (*pcVar7 == 'E')) goto LAB_14004526f;
        lVar3 = FUN_140044d90(param_1,&local_c0,uVar13,param_4);
        if (lVar3 == 0) {
          lVar3 = 0;
          goto LAB_140045316;
        }
        plVar9 = (longlong *)param_1[3];
        if (plVar9 == (longlong *)param_1[4]) {
          plVar12 = (longlong *)param_1[2];
          uVar14 = (longlong)plVar9 - (longlong)plVar12;
          if (plVar12 == param_1 + 5) {
            puVar6 = malloc(uVar14 * 2);
            if (puVar6 == (undefined8 *)0x0) goto LAB_140045358;
            uVar13 = uVar14;
            FUN_14000ff70(puVar6,plVar12,uVar14);
            param_1[2] = (longlong)puVar6;
          }
          else {
            puVar6 = realloc(plVar12,uVar14 * 2);
            param_1[2] = (longlong)puVar6;
            if (puVar6 == (undefined8 *)0x0) goto LAB_140045358;
          }
          plVar9 = (longlong *)((longlong)puVar6 + uVar14);
          param_1[4] = (longlong)(puVar6 + ((longlong)uVar14 >> 2));
        }
        param_1[3] = (longlong)(plVar9 + 1);
        *plVar9 = lVar3;
        pcVar7 = (char *)*param_1;
        bVar15 = pcVar7 == (char *)param_1[1];
      } while ((bVar15) || (*pcVar7 != 'Q'));
      *param_1 = (longlong)(pcVar7 + 1);
      uVar1 = *(undefined1 *)((longlong)param_1 + 0x30a);
      *(undefined1 *)((longlong)param_1 + 0x30a) = 1;
      lVar3 = FUN_14003d870(param_1);
      *(undefined1 *)((longlong)param_1 + 0x30a) = uVar1;
      if ((lVar3 == 0) ||
         ((pcVar7 = (char *)*param_1, local_48 = lVar3, pcVar7 == (char *)param_1[1] ||
          (*pcVar7 != 'E')))) {
        lVar3 = 0;
      }
      else {
LAB_14004526f:
        *param_1 = (longlong)(pcVar7 + 1);
        plVar12 = param_1;
        FUN_14003a920(&local_e0,(longlong)param_1,param_3,param_4);
        plVar9 = (longlong *)param_1[0x266];
        lVar11 = plVar9[1];
        plVar8 = plVar9;
        if (lVar11 - 0xfc0U < 0xfffffffffffff010) {
          uVar10 = 0x1000;
          plVar8 = malloc(0x1000);
          if (plVar8 == (longlong *)0x0) goto LAB_14004535d;
          *plVar8 = (longlong)plVar9;
          plVar8[1] = 0;
          param_1[0x266] = (longlong)plVar8;
          lVar11 = 0;
        }
        plVar8[1] = lVar11 + 0x30;
        lVar3 = (longlong)plVar8 + lVar11 + 0x10;
        *(undefined2 *)((longlong)plVar8 + lVar11 + 0x18) = 0x26;
        *(byte *)((longlong)plVar8 + lVar11 + 0x1a) =
             *(byte *)((longlong)plVar8 + lVar11 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar8 + lVar11 + 0x10) = &PTR_FUN_140062740;
        *(undefined8 *)((longlong)plVar8 + lVar11 + 0x20) = local_60;
        puVar6 = (undefined8 *)((longlong)plVar8 + lVar11 + 0x28);
        *puVar6 = local_e0;
        puVar6[1] = uStack_d8;
        *(longlong *)((longlong)plVar8 + lVar11 + 0x38) = local_48;
      }
LAB_140045316:
      local_d0[0x54] = local_c8 * 8 + local_d0[0x53];
      if (local_c0 == &local_a8) {
        return lVar3;
      }
      free(local_c0);
      return lVar3;
    }
    if (*psVar2 == 0x7054) {
      *param_1 = (longlong)(psVar2 + 1);
      local_d0 = (longlong *)FUN_140044d90(param_1,param_2,param_3,param_4);
      if (local_d0 != (longlong *)0x0) {
        lVar3 = FUN_140045810((longlong)param_1,&local_d0,param_3,param_4);
        return lVar3;
      }
    }
  }
  return 0;
}

