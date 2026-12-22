
void vdbeSorterListToPMA(long param_1,undefined8 *param_2)

{
  undefined8 uVar1;
  undefined1 auVar2 [16];
  int iVar3;
  undefined4 uVar4;
  long lVar5;
  byte bVar6;
  long lVar7;
  ulong uVar8;
  int *piVar9;
  int *piVar10;
  long in_FS_OFFSET;
  undefined1 local_88 [16];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  byte local_4a;
  byte local_49;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar7 = *(long *)(param_1 + 0x48);
  uVar1 = *(undefined8 *)(*(long *)(param_1 + 0x10) + 0x20);
  if (lVar7 == 0) {
    iVar3 = vdbeSorterOpenTempFile(uVar1,0,param_1 + 0x48);
    if (iVar3 != 0) goto LAB_00417ad6;
    lVar7 = *(long *)(param_1 + 0x48);
  }
  vdbeSorterExtendFile(uVar1,lVar7,(long)*(int *)(param_2 + 2) + *(long *)(param_1 + 0x50) + 9);
  iVar3 = vdbeSorterSort(param_1,param_2);
  if (iVar3 == 0) {
    lVar7 = *(long *)(param_1 + 0x50);
    uVar1 = *(undefined8 *)(param_1 + 0x48);
    local_88 = (undefined1  [16])0x0;
    iVar3 = *(int *)(*(long *)(param_1 + 0x10) + 0xc);
    local_78 = (undefined1  [16])0x0;
    local_68 = (undefined1  [16])0x0;
    lVar5 = sqlite3Malloc((long)iVar3);
    local_88._8_8_ = lVar5;
    if (lVar5 == 0) {
      local_88._0_4_ = 7;
    }
    else {
      lVar5 = lVar7 % (long)iVar3;
      uVar4 = (undefined4)lVar5;
      local_78._8_4_ = uVar4;
      auVar2 = local_78;
      local_68._8_8_ = uVar1;
      local_68._0_8_ = lVar7 - lVar5;
      local_78._4_4_ = uVar4;
      local_78._0_4_ = iVar3;
      local_78._8_8_ = auVar2._8_8_;
    }
    iVar3 = *(int *)(param_2 + 2);
    uVar8 = (ulong)iVar3;
    *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + 1;
    bVar6 = (byte)iVar3;
    if (uVar8 < 0x80) {
      uVar4 = 1;
      local_4a = bVar6;
    }
    else if (uVar8 < 0x4000) {
      local_49 = bVar6 & 0x7f;
      uVar4 = 2;
      local_4a = (byte)(uVar8 >> 7) | 0x80;
    }
    else {
      uVar4 = putVarint64(&local_4a);
    }
    vdbePmaWriteBlob(local_88,&local_4a,uVar4);
    piVar9 = (int *)*param_2;
    while (piVar10 = piVar9, piVar9 != (int *)0x0) {
      while( true ) {
        piVar9 = *(int **)(piVar10 + 2);
        uVar8 = (ulong)*piVar10;
        bVar6 = (byte)*piVar10;
        if (uVar8 < 0x80) {
          uVar4 = 1;
          local_4a = bVar6;
        }
        else if (uVar8 < 0x4000) {
          local_49 = bVar6 & 0x7f;
          uVar4 = 2;
          local_4a = (byte)(uVar8 >> 7) | 0x80;
        }
        else {
          uVar4 = putVarint64(&local_4a);
        }
        vdbePmaWriteBlob(local_88,&local_4a,uVar4);
        vdbePmaWriteBlob(local_88,piVar10 + 4,*piVar10);
        if (param_2[1] != 0) break;
        sqlite3_free(piVar10);
        piVar10 = piVar9;
        if (piVar9 == (int *)0x0) goto LAB_00417c30;
      }
    }
LAB_00417c30:
    *param_2 = 0;
    vdbePmaWriterFinish(local_88,param_1 + 0x50);
  }
LAB_00417ad6:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

