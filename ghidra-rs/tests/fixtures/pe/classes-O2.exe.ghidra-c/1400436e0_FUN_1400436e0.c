
longlong FUN_1400436e0(longlong *param_1,longlong param_2,undefined8 param_3,undefined1 **param_4)

{
  short *psVar1;
  undefined1 uVar2;
  longlong *plVar3;
  short *psVar4;
  undefined8 *puVar5;
  char *pcVar6;
  undefined1 **ppuVar7;
  undefined8 *puVar8;
  longlong lVar9;
  char cVar10;
  undefined8 uVar11;
  longlong *plVar12;
  char *pcVar13;
  int _Val;
  char *pcVar14;
  ulonglong uVar15;
  longlong lVar16;
  char *pcVar17;
  short *psVar18;
  short *psVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  undefined8 local_f8 [2];
  undefined8 local_e8;
  longlong local_e0;
  longlong *local_d8;
  longlong local_d0;
  undefined8 *local_c8;
  undefined8 *local_c0;
  longlong *local_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  longlong local_70;
  char *local_68;
  longlong lStack_60;
  longlong local_58;
  longlong local_50;
  longlong local_48;
  
  if (param_2 != 0) {
    param_1[0x54] = param_1[0x53];
  }
  psVar19 = (short *)*param_1;
  psVar18 = (short *)param_1[1];
  if ((ulonglong)((longlong)psVar18 - (longlong)psVar19) < 2) {
    return 0;
  }
  if (*psVar19 == 0x7455) {
    psVar1 = psVar19 + 1;
    *param_1 = (longlong)psVar1;
    psVar4 = psVar1;
    if ((psVar18 == psVar1) || (9 < (int)(char)*psVar1 - 0x30U)) {
      lVar9 = 0;
      psVar1 = (short *)0x0;
    }
    else {
      psVar19 = psVar19 + 1;
      do {
        if (9 < (int)(char)*psVar4 - 0x30U) goto LAB_14004388e;
        psVar4 = (short *)((longlong)psVar4 + 1);
        *param_1 = (longlong)psVar4;
        psVar19 = (short *)((longlong)psVar19 + 1);
      } while (psVar4 != psVar18);
      psVar19 = psVar18;
LAB_14004388e:
      lVar9 = (longlong)psVar19 - (longlong)psVar1;
    }
    if (psVar4 == psVar18) {
      return 0;
    }
    if ((char)*psVar4 != '_') {
      return 0;
    }
    *param_1 = (longlong)((longlong)psVar4 + 1);
    plVar12 = (longlong *)param_1[0x266];
    lVar16 = plVar12[1];
    plVar3 = plVar12;
    if (lVar16 - 0xfd0U < 0xfffffffffffff010) {
      uVar11 = 0x1000;
      plVar3 = malloc(0x1000);
      if (plVar3 == (longlong *)0x0) {
LAB_140043dd3:
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar11,param_2,param_3,param_4);
      }
      *plVar3 = (longlong)plVar12;
      plVar3[1] = 0;
      param_1[0x266] = (longlong)plVar3;
      lVar16 = 0;
    }
    plVar3[1] = lVar16 + 0x20;
    *(undefined2 *)((longlong)plVar3 + lVar16 + 0x18) = 0x4033;
    *(byte *)((longlong)plVar3 + lVar16 + 0x1a) =
         *(byte *)((longlong)plVar3 + lVar16 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar3 + lVar16 + 0x10) = &PTR_FUN_140062380;
    *(short **)((longlong)plVar3 + lVar16 + 0x20) = psVar1;
    *(longlong *)((longlong)plVar3 + lVar16 + 0x28) = lVar9;
    return (longlong)plVar3 + lVar16 + 0x10;
  }
  if (*psVar19 != 0x6c55) {
    if (*psVar19 != 0x6255) {
      return 0;
    }
    psVar19 = psVar19 + 1;
    *param_1 = (longlong)psVar19;
    if ((psVar18 != psVar19) && ((int)(char)*psVar19 - 0x30U < 10)) {
      do {
        if (9 < (int)(char)*psVar19 - 0x30U) break;
        psVar19 = (short *)((longlong)psVar19 + 1);
        *param_1 = (longlong)psVar19;
      } while (psVar19 != psVar18);
    }
    if (psVar19 == psVar18) {
      return 0;
    }
    if ((char)*psVar19 != '_') {
      return 0;
    }
    *param_1 = (longlong)((longlong)psVar19 + 1);
    plVar12 = (longlong *)param_1[0x266];
    lVar9 = plVar12[1];
    plVar3 = plVar12;
    if (lVar9 - 0xfd0U < 0xfffffffffffff010) {
      uVar11 = 0x1000;
      plVar3 = malloc(0x1000);
      if (plVar3 == (longlong *)0x0) goto LAB_140043dd3;
      *plVar3 = (longlong)plVar12;
      plVar3[1] = 0;
      param_1[0x266] = (longlong)plVar3;
      lVar9 = 0;
    }
    plVar3[1] = lVar9 + 0x20;
    *(undefined2 *)((longlong)plVar3 + lVar9 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar3 + lVar9 + 0x1a) =
         *(byte *)((longlong)plVar3 + lVar9 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar3 + lVar9 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar3 + lVar9 + 0x20) = "\'block-literal\'";
    *(undefined8 *)((longlong)plVar3 + lVar9 + 0x28) = 0xf;
    return (longlong)plVar3 + lVar9 + 0x10;
  }
  psVar19 = psVar19 + 1;
  *param_1 = (longlong)psVar19;
  plVar3 = (longlong *)param_1[0x53];
  plVar12 = (longlong *)param_1[0x54];
  uVar15 = (longlong)plVar12 - (longlong)plVar3;
  local_d0 = (longlong)uVar15 >> 3;
  local_48 = param_1[0x62];
  param_1[0x62] = local_d0;
  local_c8 = &local_b0;
  local_b8 = &local_70;
  local_b0 = 0;
  uStack_a8 = 0;
  local_a0 = 0;
  uStack_98 = 0;
  local_90 = 0;
  uStack_88 = 0;
  local_80 = 0;
  uStack_78 = 0;
  local_d8 = param_1;
  local_c0 = local_c8;
  if (plVar12 == (longlong *)param_1[0x55]) {
    if (plVar3 == param_1 + 0x56) {
      puVar5 = malloc(uVar15 * 2);
      if (puVar5 == (undefined8 *)0x0) goto LAB_140043dce;
      FUN_14000ff70(puVar5,plVar3,uVar15);
      param_1[0x53] = (longlong)puVar5;
    }
    else {
      puVar5 = realloc(plVar3,uVar15 * 2);
      param_1[0x53] = (longlong)puVar5;
      if (puVar5 == (undefined8 *)0x0) {
LAB_140043dce:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      psVar19 = (short *)*param_1;
      psVar18 = (short *)param_1[1];
    }
    plVar12 = (longlong *)((longlong)puVar5 + uVar15);
    param_1[0x55] = (longlong)(puVar5 + ((longlong)uVar15 >> 2));
  }
  param_1[0x54] = (longlong)(plVar12 + 1);
  *plVar12 = (longlong)&local_c8;
  local_70 = param_1[3] - param_1[2];
  uVar15 = (longlong)psVar18 - (longlong)psVar19;
  if (uVar15 != 0) {
    lVar9 = 0;
    while ((char)*psVar19 == 'T') {
      _Val = 0;
      if (1 < uVar15) {
        _Val = (int)*(char *)((longlong)psVar19 + 1);
      }
      lVar16 = 5;
      pcVar6 = memchr("yptnk",_Val,5);
      if ((pcVar6 == (char *)0x0) || (pcVar6 == "")) break;
      lVar16 = FUN_140044d90(param_1,&local_c8,lVar16,param_4);
      if (lVar16 == 0) goto LAB_140043d92;
      plVar12 = (longlong *)param_1[3];
      if (plVar12 == (longlong *)param_1[4]) {
        plVar3 = (longlong *)param_1[2];
        uVar15 = (longlong)plVar12 - (longlong)plVar3;
        if (plVar3 == param_1 + 5) {
          puVar5 = malloc(uVar15 * 2);
          if (puVar5 == (undefined8 *)0x0) goto LAB_140043dce;
          FUN_14000ff70(puVar5,plVar3,uVar15);
          param_1[2] = (longlong)puVar5;
        }
        else {
          puVar5 = realloc(plVar3,uVar15 * 2);
          param_1[2] = (longlong)puVar5;
          if (puVar5 == (undefined8 *)0x0) goto LAB_140043dce;
        }
        plVar12 = (longlong *)((longlong)puVar5 + uVar15);
        param_1[4] = (longlong)(puVar5 + ((longlong)uVar15 >> 2));
      }
      param_1[3] = (longlong)(plVar12 + 1);
      *plVar12 = lVar16;
      psVar19 = (short *)*param_1;
      uVar15 = param_1[1] - (longlong)psVar19;
      if (uVar15 == 0) break;
    }
  }
  uVar20 = local_70 >> 3;
  plVar12 = param_1;
  uVar15 = uVar20;
  FUN_14003a920(&local_e8,(longlong)param_1,uVar20,param_4);
  if (local_e0 == 0) {
    param_1[0x54] = param_1[0x54] + -8;
  }
  local_58 = 0;
  pcVar6 = (char *)*param_1;
  if (pcVar6 == (char *)param_1[1]) {
LAB_140043bce:
    lVar9 = 0;
    do {
      ppuVar7 = FUN_1400383e0(param_1,plVar12,uVar15,param_4);
      if (ppuVar7 == (undefined1 **)0x0) goto LAB_140043d92;
      puVar5 = (undefined8 *)param_1[3];
      if (puVar5 == (undefined8 *)param_1[4]) {
        plVar12 = (longlong *)param_1[2];
        uVar21 = (longlong)puVar5 - (longlong)plVar12;
        plVar3 = (longlong *)(uVar21 * 2);
        if (plVar12 == param_1 + 5) {
          puVar8 = malloc((size_t)plVar3);
          if (puVar8 == (undefined8 *)0x0) goto LAB_140043dce;
          uVar15 = uVar21;
          FUN_14000ff70(puVar8,plVar12,uVar21);
          param_1[2] = (longlong)puVar8;
        }
        else {
          puVar8 = realloc(plVar12,(size_t)plVar3);
          param_1[2] = (longlong)puVar8;
          plVar12 = plVar3;
          if (puVar8 == (undefined8 *)0x0) goto LAB_140043dce;
        }
        puVar5 = (undefined8 *)((longlong)puVar8 + uVar21);
        param_1[4] = (longlong)(puVar8 + ((longlong)uVar21 >> 2));
      }
      param_1[3] = (longlong)(puVar5 + 1);
      *puVar5 = ppuVar7;
    } while (((char *)param_1[1] == (char *)*param_1) ||
            ((cVar10 = *(char *)*param_1, cVar10 != 'Q' && (cVar10 != 'E'))));
LAB_140043c8c:
    FUN_14003a920(local_f8,(longlong)param_1,uVar20,param_4);
    local_50 = 0;
    pcVar6 = (char *)*param_1;
    pcVar13 = (char *)param_1[1];
    if (pcVar6 != pcVar13) {
      if (*pcVar6 == 'Q') {
        *param_1 = (longlong)(pcVar6 + 1);
        uVar2 = *(undefined1 *)((longlong)param_1 + 0x30a);
        *(undefined1 *)((longlong)param_1 + 0x30a) = 1;
        local_50 = FUN_14003d870(param_1);
        *(undefined1 *)((longlong)param_1 + 0x30a) = uVar2;
        if (local_50 == 0) goto LAB_140043d90;
        pcVar6 = (char *)*param_1;
        pcVar13 = (char *)param_1[1];
      }
      if ((pcVar6 != pcVar13) && (*pcVar6 == 'E')) {
        pcVar6 = pcVar6 + 1;
        *param_1 = (longlong)pcVar6;
        pcVar14 = pcVar6;
        if ((pcVar13 == pcVar6) || (9 < (int)*pcVar6 - 0x30U)) {
          local_68 = (char *)0x0;
          lStack_60 = 0;
        }
        else {
          do {
            if (9 < (int)*pcVar14 - 0x30U) {
              pcVar17 = pcVar14;
              goto LAB_140043d46;
            }
            pcVar14 = pcVar14 + 1;
            *param_1 = (longlong)pcVar14;
          } while (pcVar14 != pcVar13);
          pcVar17 = pcVar13;
LAB_140043d46:
          lStack_60 = (longlong)pcVar17 - (longlong)pcVar6;
          local_68 = pcVar6;
        }
        if ((pcVar14 != pcVar13) && (*pcVar14 == '_')) {
          *param_1 = (longlong)(pcVar14 + 1);
          lVar9 = FUN_1400453c0((longlong)param_1,&local_e8,&local_58,local_f8,&local_50,&local_68);
          goto LAB_140043d92;
        }
      }
    }
  }
  else {
    cVar10 = *pcVar6;
    if (cVar10 != 'Q') {
LAB_140043bbd:
      if (cVar10 != 'v') goto LAB_140043bce;
      *param_1 = (longlong)(pcVar6 + 1);
      goto LAB_140043c8c;
    }
    *param_1 = (longlong)(pcVar6 + 1);
    uVar2 = *(undefined1 *)((longlong)param_1 + 0x30a);
    *(undefined1 *)((longlong)param_1 + 0x30a) = 1;
    local_58 = FUN_14003d870(param_1);
    *(undefined1 *)((longlong)param_1 + 0x30a) = uVar2;
    if (local_58 != 0) {
      pcVar6 = (char *)*param_1;
      if ((char *)param_1[1] == pcVar6) goto LAB_140043bce;
      cVar10 = *pcVar6;
      goto LAB_140043bbd;
    }
  }
LAB_140043d90:
  lVar9 = 0;
LAB_140043d92:
  local_d8[0x54] = local_d0 * 8 + local_d8[0x53];
  if (local_c8 != &local_b0) {
    free(local_c8);
  }
  param_1[0x62] = local_48;
  return lVar9;
}

