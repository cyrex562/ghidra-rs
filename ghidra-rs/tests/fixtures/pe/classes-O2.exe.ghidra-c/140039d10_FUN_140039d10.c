
undefined1 **
FUN_140039d10(longlong *param_1,undefined1 *param_2,undefined8 param_3,undefined1 **param_4)

{
  char *pcVar1;
  char *pcVar2;
  undefined1 **ppuVar3;
  char *pcVar4;
  undefined1 **ppuVar5;
  undefined8 *puVar6;
  longlong lVar7;
  longlong *plVar8;
  undefined1 **ppuVar9;
  undefined1 **ppuVar10;
  longlong lVar11;
  undefined8 uVar12;
  undefined1 uVar13;
  uint uVar14;
  longlong *plVar15;
  longlong *plVar16;
  undefined1 **ppuVar17;
  byte *pbVar18;
  undefined1 **ppuVar19;
  undefined1 *local_f0 [19];
  undefined1 **local_58 [2];
  longlong local_48;
  
  ppuVar9 = (undefined1 **)*param_1;
  ppuVar17 = (undefined1 **)param_1[1];
  if (ppuVar17 == ppuVar9) {
LAB_140039d87:
    local_f0[0] = (undefined1 *)((ulonglong)local_f0[0] & 0xffffffffffffff00);
    ppuVar10 = local_f0;
    plVar16 = (longlong *)param_2;
    ppuVar9 = FUN_14003bff0(param_1,param_2,(undefined1 *)ppuVar10);
    if (ppuVar9 != (undefined1 **)0x0) {
      if (((char *)param_1[1] == (char *)*param_1) || (*(char *)*param_1 != 'I')) {
        if ((char)local_f0[0] != '\0') {
          ppuVar9 = (undefined1 **)0x0;
        }
        return ppuVar9;
      }
      if ((char)local_f0[0] == '\0') {
        pbVar18 = (byte *)param_1[0x26];
        if (pbVar18 == (byte *)param_1[0x27]) {
          plVar16 = (longlong *)param_1[0x25];
          ppuVar17 = (undefined1 **)(pbVar18 + -(longlong)plVar16);
          plVar15 = (longlong *)((longlong)ppuVar17 * 2);
          if (plVar16 == param_1 + 0x28) {
            puVar6 = malloc((size_t)plVar15);
            if (puVar6 == (undefined8 *)0x0) goto LAB_14003a43e;
            ppuVar10 = ppuVar17;
            FUN_14000ff70(puVar6,plVar16,(ulonglong)ppuVar17);
            param_1[0x25] = (longlong)puVar6;
          }
          else {
            puVar6 = realloc(plVar16,(size_t)plVar15);
            param_1[0x25] = (longlong)puVar6;
            plVar16 = plVar15;
            if (puVar6 == (undefined8 *)0x0) {
LAB_14003a43e:
                    /* WARNING: Subroutine does not return */
              abort();
            }
          }
          pbVar18 = (byte *)((longlong)puVar6 + (longlong)ppuVar17);
          param_1[0x27] = (longlong)(puVar6 + ((longlong)ppuVar17 >> 2));
        }
        param_1[0x26] = (longlong)(pbVar18 + 8);
        *(undefined1 ***)pbVar18 = ppuVar9;
      }
      lVar7 = FUN_14003c150(param_1,(longlong *)
                                    CONCAT71((int7)((ulonglong)plVar16 >> 8),
                                             param_2 != (undefined1 *)0x0),(longlong *)ppuVar10,
                            (longlong *)param_4);
      if (lVar7 != 0) {
        if (param_2 != (undefined1 *)0x0) {
          param_2[1] = 1;
        }
        plVar15 = (longlong *)param_1[0x266];
        lVar11 = plVar15[1];
        plVar16 = (longlong *)(lVar11 - 0xfd0);
        if (plVar16 < (longlong *)0xfffffffffffff010) {
          uVar12 = 0x1000;
          plVar8 = malloc(0x1000);
          if (plVar8 == (longlong *)0x0) {
LAB_14003a443:
                    /* WARNING: Subroutine does not return */
            FUN_1400030f0(uVar12,plVar16,ppuVar10,param_4);
          }
          *plVar8 = (longlong)plVar15;
          plVar8[1] = 0;
          param_1[0x266] = (longlong)plVar8;
          lVar11 = 0;
          plVar15 = plVar8;
        }
        plVar15[1] = lVar11 + 0x20;
        *(undefined2 *)((longlong)plVar15 + lVar11 + 0x18) = 0x402d;
        *(byte *)((longlong)plVar15 + lVar11 + 0x1a) =
             *(byte *)((longlong)plVar15 + lVar11 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar15 + lVar11 + 0x10) = &PTR_FUN_140064138;
        *(undefined1 ***)((longlong)plVar15 + lVar11 + 0x20) = ppuVar9;
        *(longlong *)((longlong)plVar15 + lVar11 + 0x28) = lVar7;
        return (undefined1 **)((longlong)plVar15 + lVar11 + 0x10);
      }
    }
    return (undefined1 **)0x0;
  }
  if (*(byte *)ppuVar9 == 0x5a) {
    *param_1 = (longlong)((longlong)ppuVar9 + 1);
    local_48 = FUN_140037810(param_1,0x5a,param_3,(ulonglong)param_4);
    if (local_48 == 0) {
      return (undefined1 **)0x0;
    }
    pcVar4 = (char *)*param_1;
    pcVar2 = (char *)param_1[1];
    if (pcVar4 == pcVar2) {
      return (undefined1 **)0x0;
    }
    if (*pcVar4 != 'E') {
      return (undefined1 **)0x0;
    }
    pcVar1 = pcVar4 + 1;
    *param_1 = (longlong)pcVar1;
    if ((pcVar1 != pcVar2) && (*pcVar1 == 's')) {
      *param_1 = (longlong)(pcVar4 + 2);
      pcVar4 = FUN_140049f10(pcVar4 + 2,pcVar2);
      *param_1 = (longlong)pcVar4;
      local_f0[0] = (undefined1 *)FUN_140049fb0((longlong)param_1,0x140063f0f,param_3,param_4);
      ppuVar9 = (undefined1 **)FUN_14004a070((longlong)param_1,&local_48,local_f0,param_4);
      return ppuVar9;
    }
    FUN_140039b20((longlong *)local_f0,(longlong)param_1);
    pcVar4 = (char *)*param_1;
    if ((pcVar4 == (char *)param_1[1]) || (*pcVar4 != 'd')) {
      local_58[0] = FUN_140039d10(param_1,param_2,param_3,param_4);
      if (local_58[0] != (undefined1 **)0x0) {
        pcVar4 = FUN_140049f10((char *)*param_1,(char *)param_1[1]);
        *param_1 = (longlong)pcVar4;
LAB_14003a2f9:
        ppuVar9 = (undefined1 **)FUN_14004a070((longlong)param_1,&local_48,local_58,param_4);
        goto LAB_14003a310;
      }
    }
    else {
      *param_1 = (longlong)(pcVar4 + 1);
      uVar12 = CONCAT71((int7)((ulonglong)param_3 >> 8),1);
      FUN_140038290(local_58,param_1,1);
      pcVar4 = (char *)*param_1;
      if ((pcVar4 != (char *)param_1[1]) && (*pcVar4 == '_')) {
        *param_1 = (longlong)(pcVar4 + 1);
        local_58[0] = FUN_140039d10(param_1,param_2,uVar12,param_4);
        if (local_58[0] != (undefined1 **)0x0) goto LAB_14003a2f9;
      }
    }
    ppuVar9 = (undefined1 **)0x0;
LAB_14003a310:
    FUN_14003ab30((longlong *)local_f0);
    return ppuVar9;
  }
  if (*(byte *)ppuVar9 != 0x4e) goto LAB_140039d87;
  ppuVar10 = (undefined1 **)((longlong)ppuVar9 + 1);
  *param_1 = (longlong)ppuVar10;
  uVar14 = 0;
  if (ppuVar10 == ppuVar17) {
LAB_140039eb9:
    if ((ppuVar10 != ppuVar17) && (*(byte *)ppuVar10 == 0x56)) {
      ppuVar10 = (undefined1 **)((longlong)ppuVar10 + 1);
      *param_1 = (longlong)ppuVar10;
      uVar14 = uVar14 | 2;
    }
    if ((ppuVar10 != ppuVar17) && (*(byte *)ppuVar10 == 0x4b)) {
      ppuVar10 = (undefined1 **)((longlong)ppuVar10 + 1);
      *param_1 = (longlong)ppuVar10;
      uVar14 = uVar14 | 1;
    }
    if (param_2 != (undefined1 *)0x0) {
      *(uint *)(param_2 + 4) = uVar14;
    }
    if (ppuVar10 == ppuVar17) {
LAB_140039f29:
      ppuVar9 = ppuVar10;
      if (param_2 == (undefined1 *)0x0) goto LAB_140039f3a;
      ppuVar19 = (undefined1 **)0x8;
      uVar13 = 0;
    }
    else if (*(byte *)ppuVar10 == 0x4f) {
      ppuVar9 = (undefined1 **)((longlong)ppuVar10 + 1);
      *param_1 = (longlong)ppuVar9;
      if (param_2 == (undefined1 *)0x0) goto LAB_140039f3a;
      uVar13 = 2;
      ppuVar19 = (undefined1 **)0x8;
      ppuVar10 = ppuVar9;
    }
    else {
      if (*(byte *)ppuVar10 != 0x52) goto LAB_140039f29;
      ppuVar9 = (undefined1 **)((longlong)ppuVar10 + 1);
      *param_1 = (longlong)ppuVar9;
      if (param_2 == (undefined1 *)0x0) goto LAB_140039f3a;
      uVar13 = 1;
      ppuVar19 = (undefined1 **)0x8;
      ppuVar10 = ppuVar9;
    }
  }
  else {
    if (*(byte *)ppuVar10 != 0x48) {
      if (*(byte *)ppuVar10 == 0x72) {
        ppuVar10 = (undefined1 **)((longlong)ppuVar9 + 2);
        *param_1 = (longlong)ppuVar10;
        uVar14 = 4;
      }
      goto LAB_140039eb9;
    }
    ppuVar9 = (undefined1 **)((longlong)ppuVar9 + 2);
    *param_1 = (longlong)ppuVar9;
    if (param_2 == (undefined1 *)0x0) goto LAB_140039f3a;
    uVar13 = 1;
    ppuVar19 = (undefined1 **)0x18;
    ppuVar10 = ppuVar9;
  }
  param_2[(longlong)ppuVar19] = uVar13;
  ppuVar9 = ppuVar10;
  ppuVar10 = ppuVar19;
LAB_140039f3a:
  ppuVar19 = (undefined1 **)0x0;
LAB_140039f50:
  if ((ppuVar9 != ppuVar17) && (*(byte *)ppuVar9 == 0x45)) {
    *param_1 = (longlong)((longlong)ppuVar9 + 1);
    if (ppuVar19 == (undefined1 **)0x0) {
      return (undefined1 **)0x0;
    }
    if (param_1[0x25] == param_1[0x26]) {
      return (undefined1 **)0x0;
    }
    param_1[0x26] = param_1[0x26] + -8;
    return ppuVar19;
  }
  if (param_2 != (undefined1 *)0x0) {
    param_2[1] = 0;
  }
  if (ppuVar17 == ppuVar9) {
LAB_140039fb0:
    param_4 = (undefined1 **)0x0;
switchD_140039f82_caseD_45:
    ppuVar5 = (undefined1 **)FUN_14003cf00(param_1,param_2,(undefined1 *)ppuVar19,param_4);
    ppuVar10 = ppuVar19;
    goto LAB_140039fc1;
  }
  param_4 = (undefined1 **)0x0;
  uVar14 = *(byte *)ppuVar9 - 0x44;
  if (0x10 < uVar14) goto switchD_140039f82_caseD_45;
  plVar16 = (longlong *)
            ((longlong)&switchD_140039f82::switchdataD_140065884 +
            (longlong)(int)(&switchD_140039f82::switchdataD_140065884)[uVar14]);
  switch((uint)*(byte *)ppuVar9) {
  case 0x44:
    if (((ulonglong)((longlong)ppuVar17 - (longlong)ppuVar9) < 2) ||
       ((*(byte *)((longlong)ppuVar9 + 1) | 0x20) != 0x74)) goto LAB_140039fb0;
    if (ppuVar19 != (undefined1 **)0x0) {
      return (undefined1 **)0x0;
    }
    ppuVar5 = (undefined1 **)FUN_14003cb10(param_1,plVar16,ppuVar10,0);
    break;
  default:
    goto switchD_140039f82_caseD_45;
  case 0x49:
    if (ppuVar19 == (undefined1 **)0x0) {
      return (undefined1 **)0x0;
    }
    plVar16 = (longlong *)CONCAT71((int7)((ulonglong)plVar16 >> 8),param_2 != (undefined1 *)0x0);
    lVar7 = FUN_14003c150(param_1,plVar16,(longlong *)ppuVar10,(longlong *)0x0);
    if (lVar7 == 0) {
      return (undefined1 **)0x0;
    }
    if (*(byte *)(ppuVar19 + 1) == 0x2d) {
      return (undefined1 **)0x0;
    }
    if (param_2 != (undefined1 *)0x0) {
      param_2[1] = 1;
    }
    plVar15 = (longlong *)param_1[0x266];
    lVar11 = plVar15[1];
    plVar8 = plVar15;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar8 = malloc(0x1000);
      if (plVar8 == (longlong *)0x0) goto LAB_14003a443;
      *plVar8 = (longlong)plVar15;
      plVar8[1] = 0;
      param_1[0x266] = (longlong)plVar8;
      lVar11 = 0;
    }
    plVar8[1] = lVar11 + 0x20;
    *(undefined2 *)((longlong)plVar8 + lVar11 + 0x18) = 0x402d;
    *(byte *)((longlong)plVar8 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar8 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar8 + lVar11 + 0x10) = &PTR_FUN_140064138;
    *(undefined1 ***)((longlong)plVar8 + lVar11 + 0x20) = ppuVar19;
    ppuVar5 = (undefined1 **)((longlong)plVar8 + lVar11 + 0x10);
    *(longlong *)((longlong)plVar8 + lVar11 + 0x28) = lVar7;
    goto LAB_140039fcd;
  case 0x53:
    if ((1 < (ulonglong)((longlong)ppuVar17 - (longlong)ppuVar9)) &&
       (*(byte *)((longlong)ppuVar9 + 1) == 0x74)) {
      *param_1 = (longlong)((longlong)ppuVar9 + 2);
      plVar15 = (longlong *)param_1[0x266];
      lVar7 = plVar15[1];
      plVar8 = plVar15;
      if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
        uVar12 = 0x1000;
        plVar8 = malloc(0x1000);
        if (plVar8 == (longlong *)0x0) goto LAB_14003a443;
        *plVar8 = (longlong)plVar15;
        plVar8[1] = 0;
        param_1[0x266] = (longlong)plVar8;
        lVar7 = 0;
      }
      plVar8[1] = lVar7 + 0x20;
      param_4 = (undefined1 **)((longlong)plVar8 + lVar7 + 0x10);
      *(undefined2 *)((longlong)plVar8 + lVar7 + 0x18) = 0x4008;
      *(byte *)((longlong)plVar8 + lVar7 + 0x1a) =
           *(byte *)((longlong)plVar8 + lVar7 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar8 + lVar7 + 0x10) = &PTR_FUN_140060de0;
      *(undefined **)((longlong)plVar8 + lVar7 + 0x20) = &DAT_140060f1f;
      *(undefined8 *)((longlong)plVar8 + lVar7 + 0x28) = 3;
      goto LAB_14003a22f;
    }
    param_4 = (undefined1 **)FUN_14003cc40(param_1);
    if (param_4 == (undefined1 **)0x0) {
      return (undefined1 **)0x0;
    }
    if (*(byte *)(param_4 + 1) == 0x1b) goto switchD_140039f82_caseD_45;
LAB_14003a22f:
    if (ppuVar19 != (undefined1 **)0x0) {
      return (undefined1 **)0x0;
    }
    ppuVar9 = (undefined1 **)*param_1;
    ppuVar17 = (undefined1 **)param_1[1];
    ppuVar19 = param_4;
    goto LAB_140039f50;
  case 0x54:
    if (ppuVar19 != (undefined1 **)0x0) {
      return (undefined1 **)0x0;
    }
    ppuVar5 = (undefined1 **)FUN_14003c740(param_1,plVar16,(char *)ppuVar10,(char *)0x0);
  }
LAB_140039fc1:
  if (ppuVar5 == (undefined1 **)0x0) {
    return (undefined1 **)0x0;
  }
LAB_140039fcd:
  pbVar18 = (byte *)param_1[0x26];
  if (pbVar18 == (byte *)param_1[0x27]) {
    plVar16 = (longlong *)param_1[0x25];
    ppuVar9 = (undefined1 **)(pbVar18 + -(longlong)plVar16);
    if (plVar16 == param_1 + 0x28) {
      puVar6 = malloc((longlong)ppuVar9 * 2);
      if (puVar6 == (undefined8 *)0x0) goto LAB_14003a43e;
      ppuVar10 = ppuVar9;
      FUN_14000ff70(puVar6,plVar16,(ulonglong)ppuVar9);
      param_1[0x25] = (longlong)puVar6;
    }
    else {
      puVar6 = realloc(plVar16,(longlong)ppuVar9 * 2);
      param_1[0x25] = (longlong)puVar6;
      if (puVar6 == (undefined8 *)0x0) goto LAB_14003a43e;
    }
    pbVar18 = (byte *)((longlong)puVar6 + (longlong)ppuVar9);
    param_1[0x27] = (longlong)(puVar6 + ((longlong)ppuVar9 >> 2));
  }
  param_1[0x26] = (longlong)(pbVar18 + 8);
  *(undefined1 ***)pbVar18 = ppuVar5;
  ppuVar9 = (undefined1 **)*param_1;
  ppuVar3 = (undefined1 **)param_1[1];
  ppuVar17 = ppuVar9;
  ppuVar19 = ppuVar5;
  if ((ppuVar9 != ppuVar3) && (ppuVar17 = ppuVar3, *(byte *)ppuVar9 == 0x4d)) {
    ppuVar9 = (undefined1 **)((longlong)ppuVar9 + 1);
    *param_1 = (longlong)ppuVar9;
  }
  goto LAB_140039f50;
}

