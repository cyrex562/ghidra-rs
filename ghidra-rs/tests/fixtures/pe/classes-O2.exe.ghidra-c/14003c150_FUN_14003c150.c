
longlong FUN_14003c150(longlong *param_1,longlong *param_2,longlong *param_3,longlong *param_4)

{
  undefined1 uVar1;
  longlong lVar2;
  longlong lVar3;
  char cVar4;
  longlong *plVar5;
  char *pcVar6;
  undefined8 *puVar7;
  longlong lVar8;
  undefined8 uVar9;
  longlong *plVar10;
  byte bVar11;
  longlong *plVar12;
  longlong *plVar13;
  undefined8 *puVar14;
  char *pcVar15;
  bool bVar16;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  longlong local_48;
  
  pcVar15 = (char *)*param_1;
  pcVar6 = (char *)param_1[1];
  if ((pcVar15 != pcVar6) && (*pcVar15 == 'I')) {
    cVar4 = (char)param_2;
    pcVar15 = pcVar15 + 1;
    *param_1 = (longlong)pcVar15;
    if (cVar4 != '\0') {
      plVar5 = (longlong *)param_1[0x53];
      param_1[0x54] = (longlong)plVar5;
      if (plVar5 == (longlong *)param_1[0x55]) {
        if (plVar5 == param_1 + 0x56) {
          plVar5 = malloc(0);
          if (plVar5 == (longlong *)0x0) goto LAB_14003c671;
          param_1[0x53] = (longlong)plVar5;
        }
        else {
          plVar5 = realloc(plVar5,0);
          param_1[0x53] = (longlong)plVar5;
          if (plVar5 == (longlong *)0x0) {
LAB_14003c671:
                    /* WARNING: Subroutine does not return */
            abort();
          }
          pcVar15 = (char *)*param_1;
          pcVar6 = (char *)param_1[1];
        }
        param_1[0x55] = (longlong)plVar5;
      }
      param_2 = plVar5 + 1;
      param_1[0x54] = (longlong)param_2;
      *plVar5 = (longlong)(param_1 + 0x48);
      param_1[0x49] = param_1[0x48];
    }
    plVar5 = (longlong *)(param_1[3] - param_1[2] >> 3);
    bVar16 = pcVar15 == pcVar6;
    local_48 = 0;
    do {
      if ((!bVar16) && (*pcVar15 == 'E')) goto LAB_14003c5c2;
      pcVar6 = FUN_14003a460(param_1);
      if (cVar4 == '\0') {
        if (pcVar6 == (char *)0x0) {
          return 0;
        }
        puVar14 = (undefined8 *)param_1[3];
        if (puVar14 == (undefined8 *)param_1[4]) {
          param_2 = (longlong *)param_1[2];
          plVar13 = (longlong *)((longlong)puVar14 - (longlong)param_2);
          plVar10 = (longlong *)((longlong)plVar13 * 2);
          if (param_2 == param_1 + 5) {
            puVar7 = malloc((size_t)plVar10);
            if (puVar7 == (undefined8 *)0x0) goto LAB_14003c671;
            param_3 = plVar13;
            FUN_14000ff70(puVar7,param_2,(ulonglong)plVar13);
            param_1[2] = (longlong)puVar7;
          }
          else {
            puVar7 = realloc(param_2,(size_t)plVar10);
            param_1[2] = (longlong)puVar7;
            param_2 = plVar10;
            if (puVar7 == (undefined8 *)0x0) goto LAB_14003c671;
          }
          puVar14 = (undefined8 *)((longlong)puVar7 + (longlong)plVar13);
          param_1[4] = (longlong)(puVar7 + ((longlong)plVar13 >> 2));
        }
        param_1[3] = (longlong)(puVar14 + 1);
      }
      else {
        if (pcVar6 == (char *)0x0) {
          return 0;
        }
        puVar14 = (undefined8 *)param_1[3];
        if (puVar14 == (undefined8 *)param_1[4]) {
          param_2 = (longlong *)param_1[2];
          plVar13 = (longlong *)((longlong)puVar14 - (longlong)param_2);
          plVar10 = (longlong *)((longlong)plVar13 * 2);
          if (param_2 == param_1 + 5) {
            puVar7 = malloc((size_t)plVar10);
            if (puVar7 == (undefined8 *)0x0) goto LAB_14003c671;
            param_3 = plVar13;
            FUN_14000ff70(puVar7,param_2,(ulonglong)plVar13);
            param_1[2] = (longlong)puVar7;
          }
          else {
            puVar7 = realloc(param_2,(size_t)plVar10);
            param_1[2] = (longlong)puVar7;
            param_2 = plVar10;
            if (puVar7 == (undefined8 *)0x0) goto LAB_14003c671;
          }
          puVar14 = (undefined8 *)((longlong)puVar7 + (longlong)plVar13);
          param_1[4] = (longlong)(puVar7 + ((longlong)plVar13 >> 2));
        }
        param_1[3] = (longlong)(puVar14 + 1);
        *puVar14 = pcVar6;
        if (pcVar6[8] == ')') {
          local_58 = *(undefined8 *)(pcVar6 + 0x10);
          uStack_50 = *(undefined8 *)(pcVar6 + 0x18);
          plVar10 = (longlong *)param_1[0x266];
          lVar8 = plVar10[1];
          plVar13 = plVar10;
          if (lVar8 - 0xfd0U < 0xfffffffffffff010) {
            uVar9 = 0x1000;
            plVar13 = malloc(0x1000);
            if (plVar13 == (longlong *)0x0) goto LAB_14003c676;
            *plVar13 = (longlong)plVar10;
            plVar13[1] = 0;
            param_1[0x266] = (longlong)plVar13;
            lVar8 = 0;
          }
          plVar13[1] = lVar8 + 0x20;
          pcVar6 = (char *)((longlong)plVar13 + lVar8 + 0x10);
          *(undefined1 *)((longlong)plVar13 + lVar8 + 0x18) = 0x28;
          bVar11 = *(byte *)((longlong)plVar13 + lVar8 + 0x1a) & 0xf0;
          *(undefined ***)((longlong)plVar13 + lVar8 + 0x10) = &PTR_FUN_140063fd8;
          puVar14 = (undefined8 *)((longlong)plVar13 + lVar8 + 0x20);
          *puVar14 = local_58;
          puVar14[1] = uStack_50;
          *(undefined1 *)((longlong)plVar13 + lVar8 + 0x19) = 0x80;
          param_3 = (longlong *)(ulonglong)(bVar11 + 10);
          *(char *)((longlong)plVar13 + lVar8 + 0x1a) = (char)(bVar11 + 10);
          lVar2 = *(longlong *)((longlong)plVar13 + lVar8 + 0x20);
          lVar3 = *(longlong *)((longlong)plVar13 + lVar8 + 0x28);
          plVar10 = (longlong *)(lVar3 * 8);
          if (lVar3 != 0) {
            plVar12 = (longlong *)0x0;
            do {
              param_4 = (longlong *)(ulonglong)bVar11;
              if ((*(byte *)(*(longlong *)(lVar2 + (longlong)plVar12) + 10) & 3) != 1)
              goto LAB_14003c427;
              plVar12 = plVar12 + 1;
            } while (plVar10 != plVar12);
          }
          param_3 = (longlong *)(ulonglong)(bVar11 | 9);
          *(byte *)((longlong)plVar13 + lVar8 + 0x1a) = bVar11 | 9;
          param_4 = param_3;
LAB_14003c427:
          if (lVar3 != 0) {
            param_4 = (longlong *)0x0;
            do {
              if ((*(byte *)(*(longlong *)(lVar2 + (longlong)param_4) + 10) & 0xc) != 4)
              goto LAB_14003c458;
              param_4 = param_4 + 1;
            } while (plVar10 != param_4);
          }
          bVar11 = (byte)param_3 & 0xf3 | 4;
          param_3 = (longlong *)(ulonglong)bVar11;
          *(byte *)((longlong)plVar13 + lVar8 + 0x1a) = bVar11;
LAB_14003c458:
          param_2 = (longlong *)0x0;
          if (lVar3 != 0) {
            param_2 = (longlong *)0x0;
            do {
              bVar11 = *(byte *)(*(longlong *)(lVar2 + (longlong)param_2) + 9) & 0xc0;
              param_3 = (longlong *)(ulonglong)bVar11;
              if (bVar11 != 0x40) goto LAB_14003c481;
              param_2 = param_2 + 1;
            } while (plVar10 != param_2);
          }
          *(undefined1 *)((longlong)plVar13 + lVar8 + 0x19) = 0x40;
        }
        else if (pcVar6[8] == '\"') {
          pcVar6 = *(char **)(pcVar6 + 0x18);
        }
LAB_14003c481:
        puVar14 = (undefined8 *)param_1[0x49];
        if (puVar14 == (undefined8 *)param_1[0x4a]) {
          param_2 = (longlong *)param_1[0x48];
          plVar13 = (longlong *)((longlong)puVar14 - (longlong)param_2);
          plVar10 = (longlong *)((longlong)plVar13 * 2);
          if (param_2 == param_1 + 0x4b) {
            puVar7 = malloc((size_t)plVar10);
            if (puVar7 == (undefined8 *)0x0) goto LAB_14003c671;
            param_3 = plVar13;
            FUN_14000ff70(puVar7,param_2,(ulonglong)plVar13);
            param_1[0x48] = (longlong)puVar7;
          }
          else {
            puVar7 = realloc(param_2,(size_t)plVar10);
            param_1[0x48] = (longlong)puVar7;
            param_2 = plVar10;
            if (puVar7 == (undefined8 *)0x0) goto LAB_14003c671;
          }
          puVar14 = (undefined8 *)((longlong)puVar7 + (longlong)plVar13);
          param_1[0x4a] = (longlong)(puVar7 + ((longlong)plVar13 >> 2));
        }
        param_1[0x49] = (longlong)(puVar14 + 1);
      }
      *puVar14 = pcVar6;
      pcVar15 = (char *)*param_1;
      bVar16 = pcVar15 == (char *)param_1[1];
    } while ((bVar16) || (*pcVar15 != 'Q'));
    *param_1 = (longlong)(pcVar15 + 1);
    uVar1 = *(undefined1 *)((longlong)param_1 + 0x30a);
    *(undefined1 *)((longlong)param_1 + 0x30a) = 1;
    local_48 = FUN_14003d870(param_1);
    *(undefined1 *)((longlong)param_1 + 0x30a) = uVar1;
    if ((local_48 != 0) &&
       ((pcVar15 = (char *)*param_1, pcVar15 != (char *)param_1[1] && (*pcVar15 == 'E')))) {
LAB_14003c5c2:
      *param_1 = (longlong)(pcVar15 + 1);
      param_2 = param_1;
      FUN_14003a920(&local_68,(longlong)param_1,(longlong)plVar5,param_4);
      plVar10 = (longlong *)param_1[0x266];
      lVar8 = plVar10[1];
      plVar13 = plVar10;
      if (lVar8 - 0xfc0U < 0xfffffffffffff010) {
        uVar9 = 0x1000;
        plVar13 = malloc(0x1000);
        param_3 = plVar5;
        if (plVar13 == (longlong *)0x0) {
LAB_14003c676:
                    /* WARNING: Subroutine does not return */
          FUN_1400030f0(uVar9,param_2,param_3,param_4);
        }
        *plVar13 = (longlong)plVar10;
        plVar13[1] = 0;
        param_1[0x266] = (longlong)plVar13;
        lVar8 = 0;
      }
      plVar13[1] = lVar8 + 0x30;
      *(undefined2 *)((longlong)plVar13 + lVar8 + 0x18) = 0x402b;
      *(byte *)((longlong)plVar13 + lVar8 + 0x1a) =
           *(byte *)((longlong)plVar13 + lVar8 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar13 + lVar8 + 0x10) = &PTR_FUN_140064088;
      puVar14 = (undefined8 *)((longlong)plVar13 + lVar8 + 0x20);
      *puVar14 = local_68;
      puVar14[1] = uStack_60;
      *(longlong *)((longlong)plVar13 + lVar8 + 0x30) = local_48;
      return (longlong)plVar13 + lVar8 + 0x10;
    }
  }
  return 0;
}

