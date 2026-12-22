
undefined1 vdbeSorterSort(long param_1,long *param_2)

{
  undefined2 uVar1;
  int iVar2;
  char cVar3;
  undefined1 uVar4;
  code *pcVar5;
  undefined *puVar6;
  undefined *puVar7;
  long lVar8;
  long lVar9;
  undefined *puVar10;
  undefined **ppuVar11;
  undefined **ppuVar12;
  long lVar13;
  long in_FS_OFFSET;
  byte bVar14;
  undefined *apuStack_240 [65];
  undefined *local_38;
  long local_30;
  
  bVar14 = 0;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(long *)(param_1 + 0x18) == 0) {
    apuStack_240[0] = (undefined *)0x40d8ed;
    lVar8 = sqlite3VdbeAllocUnpackedRecord(*(undefined8 *)(*(long *)(param_1 + 0x10) + 0x28));
    *(long *)(param_1 + 0x18) = lVar8;
    if (lVar8 == 0) {
      uVar4 = 7;
      goto LAB_0040d89d;
    }
    lVar9 = *(long *)(param_1 + 0x10);
    uVar1 = *(undefined2 *)(*(long *)(lVar9 + 0x28) + 6);
    *(undefined1 *)(lVar8 + 0x13) = 0;
    lVar13 = *param_2;
    *(undefined2 *)(lVar8 + 0x10) = uVar1;
    cVar3 = *(char *)(lVar9 + 0x5c);
    if (cVar3 == '\x01') goto LAB_0040d91f;
LAB_0040d745:
    if (cVar3 == '\x02') {
      pcVar5 = vdbeSorterCompareText;
    }
    else {
      pcVar5 = vdbeSorterCompare;
    }
  }
  else {
    cVar3 = *(char *)(*(long *)(param_1 + 0x10) + 0x5c);
    lVar13 = *param_2;
    if (cVar3 != '\x01') goto LAB_0040d745;
LAB_0040d91f:
    pcVar5 = vdbeSorterCompareInt;
  }
  ppuVar12 = apuStack_240 + 1;
  *(code **)(param_1 + 0x40) = pcVar5;
  ppuVar11 = apuStack_240 + 1;
  for (lVar8 = 0x40; lVar8 != 0; lVar8 = lVar8 + -1) {
    *ppuVar11 = (undefined *)0x0;
    ppuVar11 = ppuVar11 + (ulong)bVar14 * -2 + 1;
  }
  if (lVar13 != 0) {
    lVar8 = param_2[1];
    lVar9 = 0;
LAB_0040d778:
    puVar6 = (undefined *)lVar9;
    lVar9 = lVar13;
    if (lVar8 == 0) goto LAB_0040d7f0;
LAB_0040d780:
    if (lVar8 == lVar9) {
      *(undefined8 *)(lVar8 + 8) = 0;
      if (puVar6 == (undefined *)0x0) {
        apuStack_240[1] = (undefined *)lVar8;
        goto LAB_0040d810;
      }
      lVar13 = 0;
    }
    else {
      iVar2 = *(int *)(lVar9 + 8);
      *(undefined8 *)(lVar9 + 8) = 0;
      lVar13 = iVar2 + lVar8;
      if (puVar6 == (undefined *)0x0) goto LAB_0040d8c4;
    }
    do {
      lVar8 = 1;
      do {
        lVar9 = lVar8;
        apuStack_240[0] = (undefined *)0x40d7b8;
        puVar6 = (undefined *)vdbeSorterMerge(param_1);
        apuStack_240[lVar9] = (undefined *)0x0;
        lVar8 = lVar9 + 1;
      } while (apuStack_240[lVar9 + 1] != (undefined *)0x0);
      apuStack_240[(long)(int)lVar9 + 1] = puVar6;
      lVar9 = lVar13;
      puVar6 = apuStack_240[1];
      while( true ) {
        apuStack_240[1] = puVar6;
        if (lVar9 == 0) goto LAB_0040d810;
        lVar8 = param_2[1];
        if (lVar8 != 0) goto LAB_0040d780;
LAB_0040d7f0:
        lVar13 = *(long *)(lVar9 + 8);
        *(undefined8 *)(lVar9 + 8) = 0;
        if (puVar6 != (undefined *)0x0) break;
        apuStack_240[1] = (undefined *)lVar9;
        lVar9 = lVar13;
        puVar6 = apuStack_240[1];
      }
    } while( true );
  }
LAB_0040d810:
  puVar6 = (undefined *)0x0;
  do {
    while( true ) {
      puVar7 = *ppuVar12;
      ppuVar11 = ppuVar12;
      if (puVar7 != (undefined *)0x0) break;
LAB_0040d83d:
      puVar7 = puVar6;
      ppuVar12 = ppuVar11 + 1;
      puVar6 = puVar7;
      if (ppuVar12 == &local_38) goto LAB_0040d890;
    }
    if (puVar6 != (undefined *)0x0) {
      puVar10 = puVar7;
      puVar7 = puVar6;
LAB_0040d835:
      apuStack_240[0] = (undefined *)0x40d83d;
      puVar6 = (undefined *)vdbeSorterMerge(param_1,puVar7,puVar10);
      goto LAB_0040d83d;
    }
    ppuVar11 = ppuVar12 + 1;
    if (ppuVar11 == &local_38) break;
    puVar10 = *ppuVar11;
    if (puVar10 != (undefined *)0x0) goto LAB_0040d835;
    ppuVar12 = ppuVar12 + 2;
    puVar6 = puVar7;
  } while (ppuVar12 != &local_38);
LAB_0040d890:
  *param_2 = (long)puVar7;
  uVar4 = *(undefined1 *)(*(long *)(param_1 + 0x18) + 0x13);
LAB_0040d89d:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    apuStack_240[0] = &UNK_0040d943;
    __stack_chk_fail();
  }
  return uVar4;
LAB_0040d8c4:
  apuStack_240[1] = (undefined *)lVar9;
  goto LAB_0040d778;
}

