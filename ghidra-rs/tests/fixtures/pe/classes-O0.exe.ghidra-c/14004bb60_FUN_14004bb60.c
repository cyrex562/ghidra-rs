
longlong FUN_14004bb60(longlong *param_1,longlong param_2)

{
  byte bVar1;
  byte bVar2;
  longlong *plVar3;
  longlong *plVar4;
  char *pcVar5;
  undefined8 uVar6;
  longlong lVar7;
  char *pcVar8;
  char *pcVar9;
  char *pcVar10;
  char *pcVar11;
  longlong lVar12;
  char *pcVar13;
  char *pcVar14;
  
  pcVar8 = (char *)*param_1;
  pcVar5 = (char *)param_1[1];
  lVar12 = param_2;
  if (pcVar8 != pcVar5) {
    do {
      lVar12 = param_2;
      if (*pcVar8 != 'B') break;
      pcVar10 = pcVar8 + 1;
      *param_1 = (longlong)pcVar10;
      if ((pcVar5 == pcVar10) || ((byte)(*pcVar10 - 0x3aU) < 0xf6)) {
        return 0;
      }
      pcVar10 = pcVar8 + 2;
      pcVar8 = pcVar5 + (-2 - (longlong)pcVar8);
      pcVar14 = (char *)0x0;
      do {
        pcVar13 = pcVar14;
        pcVar11 = pcVar8;
        pcVar9 = pcVar10;
        *param_1 = (longlong)pcVar9;
        lVar12 = (longlong)pcVar9[-1];
        pcVar14 = (char *)(lVar12 + (longlong)pcVar13 * 10 + -0x30);
        pcVar10 = pcVar9;
        if (pcVar9 == pcVar5) break;
        pcVar10 = pcVar9 + 1;
        pcVar8 = pcVar11 + -1;
      } while ((byte)(*pcVar9 - 0x30U) < 10);
      if (pcVar11 < pcVar14) {
        return 0;
      }
      *param_1 = (longlong)(pcVar9 + lVar12 + (longlong)pcVar13 * 10 + -0x30);
      if (pcVar14 == (char *)0x0) {
        return 0;
      }
      plVar3 = (longlong *)param_1[0x266];
      lVar7 = plVar3[1];
      plVar4 = plVar3;
      if (lVar7 - 0xfc0U < 0xfffffffffffff010) {
        uVar6 = 0x1000;
        plVar4 = malloc(0x1000);
        if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
          FUN_140005b00(uVar6,pcVar10,pcVar11,lVar12);
        }
        *plVar4 = (longlong)plVar3;
        plVar4[1] = 0;
        param_1[0x266] = (longlong)plVar4;
        lVar7 = 0;
      }
      plVar4[1] = lVar7 + 0x30;
      lVar12 = (longlong)plVar4 + lVar7 + 0x10;
      bVar1 = *(byte *)(param_2 + 9);
      bVar2 = *(byte *)(param_2 + 10);
      *(undefined1 *)((longlong)plVar4 + lVar7 + 0x18) = 9;
      *(byte *)((longlong)plVar4 + lVar7 + 0x19) = bVar1 & 0xc0;
      *(byte *)((longlong)plVar4 + lVar7 + 0x1a) =
           bVar2 & 0xf | *(byte *)((longlong)plVar4 + lVar7 + 0x1a) & 0xf0;
      *(undefined ***)((longlong)plVar4 + lVar7 + 0x10) = &PTR_FUN_140066b50;
      *(longlong *)((longlong)plVar4 + lVar7 + 0x20) = param_2;
      *(char **)((longlong)plVar4 + lVar7 + 0x28) = pcVar9;
      *(char **)((longlong)plVar4 + lVar7 + 0x30) = pcVar14;
      pcVar8 = (char *)*param_1;
      pcVar5 = (char *)param_1[1];
      param_2 = lVar12;
    } while (pcVar8 != pcVar5);
  }
  return lVar12;
}

