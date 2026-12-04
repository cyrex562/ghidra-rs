
undefined8 FUN_14003e140(longlong *param_1,longlong *param_2,ulonglong param_3,undefined8 param_4)

{
  longlong lVar1;
  char *pcVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  longlong lVar6;
  char *pcVar7;
  undefined8 uVar8;
  char *pcVar9;
  longlong *plVar10;
  ulonglong uVar11;
  longlong lVar12;
  undefined1 uVar13;
  
  pcVar2 = (char *)*param_1;
  pcVar7 = (char *)param_1[1];
  if (pcVar2 != pcVar7) {
    do {
      if (*pcVar2 != 'W') {
        return 0;
      }
      pcVar9 = pcVar2 + 1;
      *param_1 = (longlong)pcVar9;
      if ((pcVar9 == pcVar7) || (*pcVar9 != 'P')) {
        uVar13 = 0;
      }
      else {
        *param_1 = (longlong)(pcVar2 + 2);
        uVar13 = 1;
      }
      lVar3 = FUN_14003e5b0(param_1);
      if (lVar3 == 0) {
        return 1;
      }
      plVar10 = (longlong *)param_1[0x266];
      lVar6 = plVar10[1];
      plVar4 = plVar10;
      if (lVar6 - 0xfc0U < 0xfffffffffffff010) {
        uVar8 = 0x1000;
        plVar4 = malloc(0x1000);
        if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
          FUN_140005b00(uVar8,pcVar9,param_3,param_4);
        }
        *plVar4 = (longlong)plVar10;
        plVar4[1] = 0;
        param_1[0x266] = (longlong)plVar4;
        lVar6 = 0;
      }
      plVar4[1] = lVar6 + 0x30;
      lVar12 = (longlong)plVar4 + lVar6 + 0x10;
      lVar1 = *param_2;
      *(undefined2 *)((longlong)plVar4 + lVar6 + 0x18) = 0x401b;
      *(byte *)((longlong)plVar4 + lVar6 + 0x1a) =
           *(byte *)((longlong)plVar4 + lVar6 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar4 + lVar6 + 0x10) = &PTR_FUN_140063ee8;
      *(longlong *)((longlong)plVar4 + lVar6 + 0x20) = lVar1;
      *(longlong *)((longlong)plVar4 + lVar6 + 0x28) = lVar3;
      *(undefined1 *)((longlong)plVar4 + lVar6 + 0x30) = uVar13;
      *param_2 = lVar12;
      plVar10 = (longlong *)param_1[0x26];
      if (plVar10 == (longlong *)param_1[0x27]) {
        plVar4 = (longlong *)param_1[0x25];
        uVar11 = (longlong)plVar10 - (longlong)plVar4;
        if (plVar4 == param_1 + 0x28) {
          puVar5 = malloc(uVar11 * 2);
          if (puVar5 == (undefined8 *)0x0) goto LAB_14003e31f;
          param_3 = uVar11;
          FUN_140012980(puVar5,plVar4,uVar11);
          param_1[0x25] = (longlong)puVar5;
        }
        else {
          puVar5 = realloc(plVar4,uVar11 * 2);
          param_1[0x25] = (longlong)puVar5;
          if (puVar5 == (undefined8 *)0x0) {
LAB_14003e31f:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        plVar10 = (longlong *)((longlong)puVar5 + uVar11);
        param_1[0x27] = (longlong)(puVar5 + ((longlong)uVar11 >> 2));
      }
      param_1[0x26] = (longlong)(plVar10 + 1);
      *plVar10 = lVar12;
      pcVar2 = (char *)*param_1;
      pcVar7 = (char *)param_1[1];
    } while (pcVar2 != pcVar7);
  }
  return 0;
}

