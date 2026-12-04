
char * FUN_14003f190(longlong *param_1,undefined8 param_2,char *param_3,char *param_4)

{
  char *pcVar1;
  longlong *plVar2;
  longlong *plVar3;
  undefined8 *puVar4;
  char *pcVar5;
  undefined8 uVar6;
  char *pcVar7;
  char *pcVar8;
  ulonglong uVar9;
  undefined8 *puVar10;
  char *pcVar11;
  char *pcVar12;
  char *pcVar13;
  longlong lVar14;
  undefined8 local_38;
  
  pcVar5 = (char *)*param_1;
  pcVar1 = (char *)param_1[1];
  if (pcVar5 == pcVar1) {
    return (char *)0x0;
  }
  if (*pcVar5 != 'T') {
    return (char *)0x0;
  }
  pcVar11 = pcVar5 + 1;
  *param_1 = (longlong)pcVar11;
  if ((pcVar11 == pcVar1) || (*pcVar11 != 'L')) {
    pcVar12 = (char *)0x0;
  }
  else {
    pcVar11 = pcVar5 + 2;
    *param_1 = (longlong)pcVar11;
    if (pcVar1 == pcVar11) {
      return (char *)0x0;
    }
    if ((byte)(*pcVar11 - 0x3aU) < 0xf6) {
      return (char *)0x0;
    }
    pcVar13 = (char *)0x0;
    param_4 = pcVar5 + 4;
    do {
      pcVar11 = param_4;
      pcVar7 = pcVar13;
      param_3 = pcVar11 + -1;
      *param_1 = (longlong)param_3;
      pcVar12 = (char *)(longlong)pcVar11[-2];
      param_4 = pcVar12;
      if (param_3 == pcVar1) break;
      param_4 = pcVar11 + 1;
      pcVar13 = pcVar12 + (longlong)pcVar7 * 10 + -0x30;
    } while ((byte)(pcVar11[-1] - 0x30U) < 10);
    if (param_3 == pcVar1) {
      return (char *)0x0;
    }
    if (*param_3 != '_') {
      return (char *)0x0;
    }
    pcVar12 = pcVar12 + (longlong)pcVar7 * 10 + -0x2f;
    *param_1 = (longlong)pcVar11;
  }
  if (pcVar11 == pcVar1) {
    return (char *)0x0;
  }
  if (*pcVar11 == '_') {
    pcVar13 = (char *)0x0;
  }
  else {
    if ((byte)(*pcVar11 - 0x3aU) < 0xf6) {
      return (char *)0x0;
    }
    pcVar7 = (char *)0x0;
    param_3 = pcVar11 + 1;
    do {
      pcVar11 = param_3;
      pcVar8 = pcVar7;
      param_3 = (char *)((longlong)pcVar8 * 5);
      *param_1 = (longlong)pcVar11;
      pcVar13 = (char *)(longlong)pcVar11[-1];
      param_4 = pcVar13;
      if (pcVar11 == pcVar1) break;
      param_4 = (char *)(ulonglong)(byte)(*pcVar11 - 0x30U);
      param_3 = pcVar11 + 1;
      pcVar7 = pcVar13 + (longlong)pcVar8 * 10 + -0x30;
    } while ((byte)(*pcVar11 - 0x30U) < 10);
    if (pcVar11 == pcVar1) {
      return (char *)0x0;
    }
    if (*pcVar11 != '_') {
      return (char *)0x0;
    }
    pcVar13 = pcVar13 + (longlong)pcVar8 * 10 + -0x2f;
  }
  *param_1 = (longlong)(pcVar11 + 1);
  if (*(char *)((longlong)param_1 + 0x30a) == '\x01') {
    plVar2 = (longlong *)param_1[0x266];
    pcVar12 = (char *)plVar2[1];
    plVar3 = plVar2;
    if (pcVar12 + -0xfd0 < (char *)0xfffffffffffff010) {
      uVar6 = 0x1000;
      plVar3 = malloc(0x1000);
      if (plVar3 == (longlong *)0x0) goto LAB_14003f555;
      *plVar3 = (longlong)plVar2;
      plVar3[1] = 0;
      param_1[0x266] = (longlong)plVar3;
      pcVar12 = (char *)0x0;
    }
    plVar3[1] = (longlong)(pcVar12 + 0x20);
    ((char *)((longlong)(plVar3 + 3) + (longlong)pcVar12))[0] = '\b';
    ((char *)((longlong)(plVar3 + 3) + (longlong)pcVar12))[1] = '@';
    pcVar12[(longlong)plVar3 + 0x1a] = pcVar12[(longlong)plVar3 + 0x1a] & 0xf0U | 5;
    *(undefined ***)((longlong)(plVar3 + 2) + (longlong)pcVar12) = &PTR_FUN_140063e40;
    *(char **)((longlong)(plVar3 + 4) + (longlong)pcVar12) = pcVar5;
    *(longlong *)((longlong)(plVar3 + 5) + (longlong)pcVar12) = (longlong)pcVar11 - (longlong)pcVar5
    ;
    return (char *)((longlong)plVar3 + (longlong)pcVar12) + 0x10;
  }
  if ((*(char *)((longlong)param_1 + 0x309) != '\x01') || (pcVar12 != (char *)0x0)) {
    pcVar5 = (char *)(param_1[0x54] - param_1[0x53] >> 3);
    if (pcVar12 < pcVar5) {
      plVar2 = *(longlong **)(param_1[0x53] + (longlong)pcVar12 * 8);
      param_4 = (char *)0x0;
      if (plVar2 != (longlong *)0x0) {
        param_4 = (char *)(plVar2[1] - *plVar2 >> 3);
        if (pcVar13 < param_4) {
          return *(char **)(*plVar2 + (longlong)pcVar13 * 8);
        }
      }
    }
    if (pcVar5 < pcVar12) {
      return (char *)0x0;
    }
    if ((char *)param_1[0x62] != pcVar12) {
      return (char *)0x0;
    }
    if (pcVar12 == pcVar5) {
      local_38 = 0;
      FUN_14003ff40(param_1 + 0x53,&local_38);
    }
    pcVar5 = (char *)FUN_14003fff0((longlong)param_1,0x140063f83,pcVar5,param_4);
    return pcVar5;
  }
  plVar2 = (longlong *)param_1[0x266];
  lVar14 = plVar2[1];
  plVar3 = plVar2;
  if (lVar14 - 0xfc0U < 0xfffffffffffff010) {
    uVar6 = 0x1000;
    plVar3 = malloc(0x1000);
    if (plVar3 == (longlong *)0x0) {
LAB_14003f555:
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar6,pcVar12,param_3,param_4);
    }
    *plVar3 = (longlong)plVar2;
    plVar3[1] = 0;
    param_1[0x266] = (longlong)plVar3;
    lVar14 = 0;
  }
  plVar3[1] = lVar14 + 0x30;
  *(undefined2 *)((longlong)plVar3 + lVar14 + 0x18) = 0x802c;
  *(byte *)((longlong)plVar3 + lVar14 + 0x1a) =
       *(byte *)((longlong)plVar3 + lVar14 + 0x1a) & 0xf0 | 10;
  *(undefined ***)((longlong)plVar3 + lVar14 + 0x10) = &PTR_FUN_140063f98;
  *(char **)((longlong)plVar3 + lVar14 + 0x20) = pcVar13;
  *(undefined8 *)((longlong)plVar3 + lVar14 + 0x28) = 0;
  *(undefined1 *)((longlong)plVar3 + lVar14 + 0x30) = 0;
  puVar10 = (undefined8 *)param_1[0x5b];
  if (puVar10 == (undefined8 *)param_1[0x5c]) {
    plVar2 = (longlong *)param_1[0x5a];
    uVar9 = (longlong)puVar10 - (longlong)plVar2;
    if (plVar2 == param_1 + 0x5d) {
      puVar4 = malloc(uVar9 * 2);
      if (puVar4 == (undefined8 *)0x0) goto LAB_14003f55a;
      FUN_140012980(puVar4,plVar2,uVar9);
      param_1[0x5a] = (longlong)puVar4;
    }
    else {
      puVar4 = realloc(plVar2,uVar9 * 2);
      param_1[0x5a] = (longlong)puVar4;
      if (puVar4 == (undefined8 *)0x0) {
LAB_14003f55a:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
    puVar10 = (undefined8 *)((longlong)puVar4 + uVar9);
    param_1[0x5c] = (longlong)(puVar4 + ((longlong)uVar9 >> 2));
  }
  pcVar5 = (char *)((longlong)plVar3 + lVar14 + 0x10);
  param_1[0x5b] = (longlong)(puVar10 + 1);
  *puVar10 = pcVar5;
  return pcVar5;
}

