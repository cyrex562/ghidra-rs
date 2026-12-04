
char * FUN_14003a460(longlong *param_1)

{
  char cVar1;
  longlong *plVar2;
  char *pcVar3;
  undefined8 *puVar4;
  longlong lVar5;
  longlong *plVar6;
  undefined1 **ppuVar7;
  char *pcVar8;
  undefined8 uVar9;
  longlong lVar10;
  uint uVar11;
  ulonglong in_RDX;
  longlong *plVar12;
  ulonglong uVar13;
  uint *in_R9;
  undefined8 *puVar14;
  ulonglong uVar15;
  undefined8 local_50;
  undefined8 uStack_48;
  
  pcVar3 = (char *)*param_1;
  pcVar8 = (char *)param_1[1];
  uVar13 = (longlong)pcVar8 - (longlong)pcVar3;
  if ((uVar13 == 0) ||
     (uVar11 = (int)*pcVar3 - 0x4aU >> 1 | (uint)(((int)*pcVar3 - 0x4aU & 1) != 0) << 0x1f,
     uVar15 = (ulonglong)uVar11, in_RDX = uVar15, 7 < uVar11)) goto switchD_14003a4aa_caseD_2;
  in_R9 = &switchD_14003a4aa::switchdataD_1400658c8;
  in_RDX = (longlong)&switchD_14003a4aa::switchdataD_1400658c8 +
           (longlong)(int)(&switchD_14003a4aa::switchdataD_1400658c8)[uVar15];
  switch(uVar15) {
  case 0:
    pcVar3 = pcVar3 + 1;
    *param_1 = (longlong)pcVar3;
    uVar13 = param_1[3] - param_1[2] >> 3;
    while ((pcVar3 == pcVar8 || (*pcVar3 != 'E'))) {
      pcVar8 = FUN_14003a460(param_1);
      if (pcVar8 == (char *)0x0) {
        return (char *)0x0;
      }
      puVar14 = (undefined8 *)param_1[3];
      if (puVar14 == (undefined8 *)param_1[4]) {
        plVar12 = (longlong *)param_1[2];
        uVar15 = (longlong)puVar14 - (longlong)plVar12;
        if (plVar12 == param_1 + 5) {
          puVar4 = malloc(uVar15 * 2);
          if (puVar4 == (undefined8 *)0x0) {
LAB_14003a7af:
                    /* WARNING: Subroutine does not return */
            abort();
          }
          FUN_14000ff70(puVar4,plVar12,uVar15);
          param_1[2] = (longlong)puVar4;
        }
        else {
          puVar4 = realloc(plVar12,uVar15 * 2);
          param_1[2] = (longlong)puVar4;
          if (puVar4 == (undefined8 *)0x0) goto LAB_14003a7af;
        }
        puVar14 = (undefined8 *)((longlong)puVar4 + uVar15);
        param_1[4] = (longlong)(puVar4 + ((longlong)uVar15 >> 2));
      }
      param_1[3] = (longlong)(puVar14 + 1);
      *puVar14 = pcVar8;
      pcVar8 = (char *)param_1[1];
      pcVar3 = (char *)*param_1;
    }
    *param_1 = (longlong)(pcVar3 + 1);
    plVar12 = param_1;
    FUN_14003a920(&local_50,(longlong)param_1,uVar13,in_R9);
    plVar2 = (longlong *)param_1[0x266];
    lVar5 = plVar2[1];
    plVar6 = plVar2;
    if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
      uVar9 = 0x1000;
      plVar6 = malloc(0x1000);
      if (plVar6 == (longlong *)0x0) {
LAB_14003a7b4:
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar9,plVar12,uVar13,in_R9);
      }
      *plVar6 = (longlong)plVar2;
      plVar6[1] = 0;
      param_1[0x266] = (longlong)plVar6;
      lVar5 = 0;
    }
    plVar6[1] = lVar5 + 0x20;
    *(undefined2 *)((longlong)plVar6 + lVar5 + 0x18) = 0x4029;
    *(byte *)((longlong)plVar6 + lVar5 + 0x1a) =
         *(byte *)((longlong)plVar6 + lVar5 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar6 + lVar5 + 0x10) = &PTR_FUN_1400641f0;
    puVar14 = (undefined8 *)((longlong)plVar6 + lVar5 + 0x20);
    *puVar14 = local_50;
    puVar14[1] = uStack_48;
    return (char *)((longlong)plVar6 + lVar5 + 0x10);
  case 1:
    if ((uVar13 < 2) || (pcVar3[1] != 'Z')) {
      pcVar8 = FUN_14003f3f0(param_1);
      return pcVar8;
    }
    *param_1 = (longlong)(pcVar3 + 2);
    pcVar8 = (char *)FUN_140037810(param_1,in_RDX,uVar13,0x1400658c8);
    if (pcVar8 == (char *)0x0) {
      return (char *)0x0;
    }
    pcVar3 = (char *)*param_1;
    if (pcVar3 == (char *)param_1[1]) {
      return (char *)0x0;
    }
    cVar1 = *pcVar3;
    break;
  case 5:
    if (*pcVar3 == 'T') {
      in_RDX = 0;
      if (1 < uVar13) {
        in_RDX = (ulonglong)(uint)(int)pcVar3[1];
      }
      uVar13 = 5;
      pcVar8 = memchr("yptnk",(int)in_RDX,5);
      if (pcVar8 != (char *)0x0 && pcVar8 != "") {
        lVar5 = FUN_140044d90(param_1,0,uVar13,(undefined1 **)in_R9);
        if (lVar5 == 0) {
          return (char *)0x0;
        }
        pcVar8 = FUN_14003a460(param_1);
        if (pcVar8 == (char *)0x0) {
          return (char *)0x0;
        }
        plVar2 = (longlong *)param_1[0x266];
        lVar10 = plVar2[1];
        plVar12 = (longlong *)(lVar10 - 0xfd0);
        plVar6 = plVar2;
        if (plVar12 < (longlong *)0xfffffffffffff010) {
          uVar9 = 0x1000;
          plVar6 = malloc(0x1000);
          if (plVar6 == (longlong *)0x0) goto LAB_14003a7b4;
          *plVar6 = (longlong)plVar2;
          plVar6[1] = 0;
          param_1[0x266] = (longlong)plVar6;
          lVar10 = 0;
        }
        plVar6[1] = lVar10 + 0x20;
        *(undefined2 *)((longlong)plVar6 + lVar10 + 0x18) = 0x4022;
        *(byte *)((longlong)plVar6 + lVar10 + 0x1a) =
             *(byte *)((longlong)plVar6 + lVar10 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar6 + lVar10 + 0x10) = &PTR_FUN_1400642a8;
        *(longlong *)((longlong)plVar6 + lVar10 + 0x20) = lVar5;
        *(char **)((longlong)plVar6 + lVar10 + 0x28) = pcVar8;
        return (char *)((longlong)plVar6 + lVar10 + 0x10);
      }
    }
  default:
switchD_14003a4aa_caseD_2:
    ppuVar7 = FUN_1400383e0(param_1,in_RDX,uVar13,(undefined1 **)in_R9);
    return (char *)ppuVar7;
  case 7:
    *param_1 = (longlong)(pcVar3 + 1);
    pcVar8 = (char *)FUN_14003d870(param_1);
    if (pcVar8 == (char *)0x0) {
      return (char *)0x0;
    }
    pcVar3 = (char *)*param_1;
    if (pcVar3 == (char *)param_1[1]) {
      return (char *)0x0;
    }
    cVar1 = *pcVar3;
  }
  if (cVar1 == 'E') {
    *param_1 = (longlong)(pcVar3 + 1);
    return pcVar8;
  }
  return (char *)0x0;
}

