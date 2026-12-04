
longlong FUN_140043390(longlong *param_1,undefined8 *param_2)

{
  char *pcVar1;
  longlong *plVar2;
  undefined8 uVar3;
  longlong *plVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  char *pcVar7;
  char *pcVar8;
  longlong lVar9;
  char *pcVar10;
  
  pcVar1 = (char *)*param_1;
  pcVar10 = (char *)param_1[1];
  pcVar7 = pcVar1;
  if ((pcVar1 != pcVar10) && (*pcVar1 == 'n')) {
    pcVar7 = pcVar1 + 1;
    *param_1 = (longlong)pcVar7;
  }
  if ((pcVar10 != pcVar7) && ((int)*pcVar7 - 0x30U < 10)) {
    do {
      if (9 < (int)*pcVar7 - 0x30U) {
        pcVar8 = pcVar7;
        goto LAB_140043400;
      }
      pcVar8 = pcVar7 + 1;
      *param_1 = (longlong)pcVar8;
      pcVar7 = pcVar8;
    } while (pcVar8 != pcVar10);
    pcVar7 = pcVar10;
LAB_140043400:
    if ((longlong)pcVar7 - (longlong)pcVar1 == 0) {
      return 0;
    }
    if (pcVar8 == pcVar10) {
      return 0;
    }
    if (*pcVar8 == 'E') {
      *param_1 = (longlong)(pcVar8 + 1);
      plVar2 = (longlong *)param_1[0x266];
      lVar9 = plVar2[1];
      plVar4 = plVar2;
      if (lVar9 - 0xfc0U < 0xfffffffffffff010) {
        uVar5 = 0x1000;
        puVar6 = param_2;
        plVar4 = malloc(0x1000);
        if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
          FUN_1400030f0(uVar5,puVar6,lVar9,pcVar10);
        }
        *plVar4 = (longlong)plVar2;
        plVar4[1] = 0;
        param_1[0x266] = (longlong)plVar4;
        lVar9 = 0;
      }
      plVar4[1] = lVar9 + 0x30;
      uVar5 = *param_2;
      uVar3 = param_2[1];
      *(undefined2 *)((longlong)plVar4 + lVar9 + 0x18) = 0x404d;
      *(byte *)((longlong)plVar4 + lVar9 + 0x1a) =
           *(byte *)((longlong)plVar4 + lVar9 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar4 + lVar9 + 0x10) = &PTR_FUN_140061f30;
      puVar6 = (undefined8 *)((longlong)plVar4 + lVar9 + 0x20);
      *puVar6 = uVar5;
      puVar6[1] = uVar3;
      *(char **)((longlong)plVar4 + lVar9 + 0x30) = pcVar1;
      *(longlong *)((longlong)plVar4 + lVar9 + 0x38) = (longlong)pcVar7 - (longlong)pcVar1;
      return (longlong)plVar4 + lVar9 + 0x10;
    }
  }
  return 0;
}

