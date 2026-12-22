
undefined4 sqlite3VdbeSorterWrite_isra_0(int *param_1,long param_2)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  ulong uVar4;
  long lVar5;
  long lVar6;
  byte bVar7;
  int iVar8;
  long lVar9;
  long lVar10;
  int iVar11;
  int iVar12;
  undefined4 *puVar13;
  long in_FS_OFFSET;
  uint local_34;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_34 = (uint)*(byte *)(*(long *)(param_2 + 0x10) + 1);
  if (0x7f < local_34) {
    sqlite3GetVarint32(*(long *)(param_2 + 0x10) + 1,&local_34);
  }
  if ((local_34 - 1 < 9) && (local_34 != 7)) {
    bVar7 = *(byte *)(param_1 + 0x17) & 1;
  }
  else {
    bVar7 = 0;
    if ((10 < (int)local_34) && ((local_34 & 1) != 0)) {
      bVar7 = *(byte *)(param_1 + 0x17) & 2;
    }
  }
  *(byte *)(param_1 + 0x17) = bVar7;
  iVar1 = *(int *)(param_2 + 0xc);
  uVar4 = (ulong)iVar1;
  iVar8 = 1;
  iVar12 = iVar1 + 0x10;
  while (uVar4 = uVar4 >> 7, uVar4 != 0) {
    iVar8 = iVar8 + 1;
  }
  iVar2 = param_1[1];
  lVar6 = *(long *)(param_1 + 0x10);
  iVar8 = iVar8 + iVar1;
  if (iVar2 == 0) {
    iVar11 = param_1[0x12];
LAB_00417e65:
    uVar3 = 0;
    param_1[0x12] = iVar11 + iVar8;
    iVar2 = param_1[2];
joined_r0x00417e6b:
    if (iVar2 < iVar8) {
      param_1[2] = iVar8;
    }
    if (lVar6 != 0) {
      iVar11 = param_1[0x14];
      goto LAB_00417dc7;
    }
LAB_00417e7d:
    puVar13 = (undefined4 *)sqlite3Malloc((long)iVar12);
    if (puVar13 == (undefined4 *)0x0) goto LAB_00417f7e;
    *(undefined8 *)(puVar13 + 2) = *(undefined8 *)(param_1 + 0xe);
  }
  else {
    if (lVar6 == 0) {
      iVar11 = param_1[0x12];
      if (iVar2 < iVar11) {
LAB_00417d7e:
        *(undefined1 *)(param_1 + 0x16) = 1;
        uVar3 = vdbeSorterListToPMA(param_1 + 0x18,param_1 + 0xe);
        param_1[0x14] = 0;
        lVar6 = *(long *)(param_1 + 0x10);
        param_1[0x12] = iVar8;
        iVar2 = param_1[2];
        goto joined_r0x00417e6b;
      }
      if (*param_1 < iVar11) {
        if (mem0._24_4_ == 0) goto LAB_00417e65;
        goto LAB_00417d7e;
      }
      param_1[0x12] = iVar11 + iVar8;
      if (param_1[2] < iVar8) {
        param_1[2] = iVar8;
      }
      uVar3 = 0;
      goto LAB_00417e7d;
    }
    iVar11 = param_1[0x14];
    if ((iVar11 != 0) && (iVar2 < iVar12 + iVar11)) goto LAB_00417d7e;
    param_1[0x12] = param_1[0x12] + iVar8;
    if (param_1[2] < iVar8) {
      param_1[2] = iVar8;
    }
    uVar3 = 0;
LAB_00417dc7:
    lVar5 = (long)param_1[0x15];
    lVar10 = *(long *)(param_1 + 0xe);
    if (param_1[0x15] < iVar12 + iVar11) {
      lVar9 = (long)(iVar12 + iVar11);
      iVar8 = -1;
      if (lVar10 != 0) {
        iVar8 = (int)lVar10 - (int)lVar6;
      }
      while (lVar5 = lVar5 * 2, lVar5 < lVar9) {
      }
      if (param_1[1] <= lVar5) {
        lVar5 = (long)param_1[1];
      }
      if (lVar9 <= lVar5) {
        lVar9 = lVar5;
      }
      lVar6 = sqlite3Realloc(lVar6,lVar9);
      if (lVar6 == 0) {
LAB_00417f7e:
        uVar3 = 7;
        goto LAB_00417e16;
      }
      if (iVar8 < 0) {
        lVar10 = *(long *)(param_1 + 0xe);
      }
      else {
        lVar10 = iVar8 + lVar6;
        *(long *)(param_1 + 0xe) = lVar10;
      }
      *(long *)(param_1 + 0x10) = lVar6;
      iVar11 = param_1[0x14];
      param_1[0x15] = (int)lVar9;
    }
    puVar13 = (undefined4 *)(iVar11 + lVar6);
    param_1[0x14] = (iVar1 + 0x17U & 0xfffffff8) + iVar11;
    if (lVar10 != 0) {
      puVar13[2] = (int)lVar10 - (int)lVar6;
    }
  }
  memcpy(puVar13 + 4,*(void **)(param_2 + 0x10),(long)*(int *)(param_2 + 0xc));
  *puVar13 = *(undefined4 *)(param_2 + 0xc);
  *(undefined4 **)(param_1 + 0xe) = puVar13;
LAB_00417e16:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

