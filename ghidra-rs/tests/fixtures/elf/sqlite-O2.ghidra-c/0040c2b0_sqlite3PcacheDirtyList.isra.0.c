
undefined1 * sqlite3PcacheDirtyList_isra_0(undefined1 *param_1)

{
  undefined1 **ppuVar1;
  uint uVar2;
  uint uVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  undefined1 *puVar6;
  bool bVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  long lVar10;
  undefined1 *puVar11;
  undefined1 **ppuVar12;
  long *plVar13;
  int iVar14;
  long in_FS_OFFSET;
  undefined1 auStack_178 [32];
  undefined1 *local_158;
  undefined1 *local_128 [2];
  long local_118 [29];
  undefined1 *local_30;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1 != (undefined1 *)0x0) {
    puVar8 = param_1;
    do {
      puVar9 = *(undefined1 **)(puVar8 + 0x38);
      *(undefined1 **)(puVar8 + 0x20) = puVar9;
      puVar8 = puVar9;
    } while (puVar9 != (undefined1 *)0x0);
    puVar8 = (undefined1 *)0x0;
    bVar7 = false;
    lVar10 = 0x20;
    ppuVar12 = local_128;
    while( true ) {
      puVar9 = (undefined1 *)0x0;
      if (lVar10 == 0) break;
      *ppuVar12 = (undefined1 *)0x0;
      lVar10 = lVar10 + -1;
      ppuVar12 = ppuVar12 + 1;
    }
LAB_0040c2fe:
    puVar4 = *(undefined1 **)(param_1 + 0x20);
    ppuVar12 = local_128;
    iVar14 = 0;
    *(undefined8 *)(param_1 + 0x20) = 0;
    while (puVar9 != (undefined1 *)0x0) {
      uVar2 = *(uint *)(puVar9 + 0x30);
      uVar3 = *(uint *)(param_1 + 0x30);
      puVar11 = auStack_178;
      while( true ) {
        while (puVar6 = puVar9, uVar3 <= uVar2) {
          *(undefined1 **)(puVar11 + 0x20) = param_1;
          puVar5 = *(undefined1 **)(param_1 + 0x20);
          if (puVar5 == (undefined1 *)0x0) {
            *(undefined1 **)(param_1 + 0x20) = puVar6;
            goto LAB_0040c374;
          }
          puVar9 = puVar6;
          puVar11 = param_1;
          param_1 = puVar5;
          uVar3 = *(uint *)(puVar5 + 0x30);
        }
        *(undefined1 **)(puVar11 + 0x20) = puVar6;
        puVar9 = *(undefined1 **)(puVar6 + 0x20);
        if (puVar9 == (undefined1 *)0x0) break;
        uVar2 = *(uint *)(puVar9 + 0x30);
        puVar11 = puVar6;
      }
      *(undefined1 **)(puVar6 + 0x20) = param_1;
LAB_0040c374:
      iVar14 = iVar14 + 1;
      *ppuVar12 = (undefined1 *)0x0;
      if (iVar14 == 0x1f) {
        uVar2 = *(uint *)(puVar8 + 0x30);
        uVar3 = *(uint *)(local_158 + 0x30);
        puVar9 = auStack_178;
        puVar11 = local_158;
        goto joined_r0x0040c3d2;
      }
      ppuVar1 = ppuVar12 + 1;
      ppuVar12 = ppuVar12 + 1;
      param_1 = local_158;
      puVar9 = *ppuVar1;
    }
    local_128[iVar14] = param_1;
    goto LAB_0040c39f;
  }
  ppuVar12 = local_128;
  for (lVar10 = 0x20; lVar10 != 0; lVar10 = lVar10 + -1) {
    *ppuVar12 = (undefined1 *)0x0;
    ppuVar12 = ppuVar12 + 1;
  }
  local_128[1] = (undefined1 *)0x0;
  local_128[0] = (undefined1 *)0x0;
LAB_0040c425:
  plVar13 = local_118;
  puVar8 = local_128[0];
  do {
    if (local_128[1] != (undefined1 *)0x0) {
      if (puVar8 == (undefined1 *)0x0) {
        if (plVar13 == &local_28) {
LAB_0040c4d6:
          if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
            __stack_chk_fail();
          }
          return local_128[1];
        }
        puVar9 = (undefined1 *)*plVar13;
        plVar13 = plVar13 + 1;
        puVar8 = local_128[1];
        if (puVar9 == (undefined1 *)0x0) goto joined_r0x0040c4b5;
      }
      else {
        puVar9 = local_128[1];
      }
      uVar2 = *(uint *)(puVar8 + 0x30);
      uVar3 = *(uint *)(puVar9 + 0x30);
      puVar4 = auStack_178;
      while( true ) {
        while (uVar3 <= uVar2) {
          *(undefined1 **)(puVar4 + 0x20) = puVar9;
          puVar11 = *(undefined1 **)(puVar9 + 0x20);
          if (puVar11 == (undefined1 *)0x0) {
            *(undefined1 **)(puVar9 + 0x20) = puVar8;
            puVar8 = local_158;
            goto joined_r0x0040c4b5;
          }
          puVar4 = puVar9;
          puVar9 = puVar11;
          uVar3 = *(uint *)(puVar11 + 0x30);
        }
        *(undefined1 **)(puVar4 + 0x20) = puVar8;
        puVar11 = *(undefined1 **)(puVar8 + 0x20);
        if (puVar11 == (undefined1 *)0x0) break;
        uVar2 = *(uint *)(puVar11 + 0x30);
        puVar4 = puVar8;
        puVar8 = puVar11;
      }
      *(undefined1 **)(puVar8 + 0x20) = puVar9;
      puVar8 = local_158;
    }
joined_r0x0040c4b5:
    local_128[1] = puVar8;
    if (plVar13 == &local_28) goto LAB_0040c4d6;
    puVar9 = (undefined1 *)*plVar13;
    plVar13 = plVar13 + 1;
    puVar8 = local_128[1];
    local_128[1] = puVar9;
  } while( true );
joined_r0x0040c3d2:
  if (uVar3 <= uVar2) {
    *(undefined1 **)(puVar9 + 0x20) = puVar11;
    puVar6 = *(undefined1 **)(puVar11 + 0x20);
    if (puVar6 == (undefined1 *)0x0) {
      *(undefined1 **)(puVar11 + 0x20) = puVar8;
      goto LAB_0040c4fc;
    }
    uVar3 = *(uint *)(puVar6 + 0x30);
    puVar9 = puVar11;
    puVar11 = puVar6;
    goto joined_r0x0040c3d2;
  }
  *(undefined1 **)(puVar9 + 0x20) = puVar8;
  puVar6 = *(undefined1 **)(puVar8 + 0x20);
  if (puVar6 == (undefined1 *)0x0) goto LAB_0040c4f8;
  uVar2 = *(uint *)(puVar6 + 0x30);
  puVar9 = puVar8;
  puVar8 = puVar6;
  goto joined_r0x0040c3d2;
LAB_0040c4f8:
  *(undefined1 **)(puVar8 + 0x20) = puVar11;
LAB_0040c4fc:
  bVar7 = true;
  puVar8 = local_158;
LAB_0040c39f:
  if (puVar4 == (undefined1 *)0x0) goto LAB_0040c40e;
  puVar9 = local_128[0];
  param_1 = puVar4;
  goto LAB_0040c2fe;
LAB_0040c40e:
  if (bVar7) {
    local_30 = puVar8;
  }
  goto LAB_0040c425;
}

