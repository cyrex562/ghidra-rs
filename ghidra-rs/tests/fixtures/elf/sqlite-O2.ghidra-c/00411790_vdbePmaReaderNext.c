
ulong vdbePmaReaderNext(long *param_1)

{
  long lVar1;
  int iVar2;
  long *plVar3;
  long lVar4;
  long lVar5;
  undefined1 auVar6 [16];
  undefined4 uVar7;
  uint uVar8;
  long lVar9;
  long lVar10;
  ulong uVar11;
  int iVar12;
  ulong uVar13;
  ulong uVar14;
  int iVar15;
  long in_FS_OFFSET;
  undefined1 local_94 [4];
  ulong local_90;
  undefined1 local_88 [16];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  byte local_4a;
  byte local_49;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_90 = 0;
  if (*param_1 < param_1[1]) {
LAB_00411a60:
    uVar8 = vdbePmaReadVarint_constprop_0(param_1,&local_90);
    uVar13 = (ulong)uVar8;
    if (uVar8 == 0) {
      *(int *)((long)param_1 + 0x14) = (int)local_90;
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        uVar14 = vdbePmaReadBlob(param_1,local_90 & 0xffffffff,param_1 + 5);
        return uVar14;
      }
      goto LAB_00411acb;
    }
  }
  else {
    plVar3 = (long *)param_1[9];
    if (plVar3 == (long *)0x0) {
LAB_00411973:
      uVar13 = 0;
    }
    else {
      lVar4 = plVar3[2];
      lVar5 = plVar3[1];
      lVar10 = plVar3[7];
      local_88 = (undefined1  [16])0x0;
      local_78 = (undefined1  [16])0x0;
      local_68 = (undefined1  [16])0x0;
      iVar15 = *(int *)(*(long *)(*plVar3 + 0x10) + 0xc);
      lVar9 = sqlite3Malloc((long)iVar15);
      auVar6 = local_78;
      local_88._8_8_ = lVar9;
      if (lVar9 == 0) {
        local_88._0_4_ = 7;
        lVar10 = 0;
        uVar14 = 0;
      }
      else {
        local_68._8_8_ = lVar10;
        uVar13 = lVar4 % (long)iVar15;
        lVar10 = lVar4 - uVar13;
        uVar14 = uVar13 & 0xffffffff;
        local_78._4_4_ = (int)uVar13;
        local_78._0_4_ = iVar15;
        local_78._8_8_ = auVar6._8_8_;
      }
      do {
        lVar9 = (long)*(int *)(*(long *)(lVar5 + 0x10) + 4) * 0x50 + *(long *)(lVar5 + 0x18);
        iVar15 = (int)uVar14;
        if (*(long *)(lVar9 + 0x18) == 0) {
LAB_004119f1:
          local_78._8_4_ = iVar15;
          local_68._0_8_ = lVar10;
          uVar8 = vdbePmaWriterFinish(local_88,plVar3 + 8);
          uVar13 = (ulong)uVar8;
          plVar3[5] = plVar3[7];
          plVar3[6] = plVar3[8];
          if (plVar3[6] == plVar3[2]) {
            *(undefined4 *)((long)plVar3 + 0x1c) = 1;
            if (uVar8 != 0) goto LAB_00411976;
            goto LAB_00411973;
          }
          if (uVar8 != 0) goto LAB_00411976;
          if (*(int *)((long)plVar3 + 0x1c) != 0) goto LAB_00411973;
          uVar8 = vdbePmaReaderSeek(*plVar3,param_1,plVar3 + 5);
          uVar13 = (ulong)uVar8;
          if (uVar8 == 0) goto LAB_00411a60;
          goto LAB_00411980;
        }
        iVar2 = *(int *)(lVar9 + 0x14);
        uVar14 = (ulong)iVar2;
        lVar1 = iVar15 + lVar10 + uVar14;
        uVar13 = uVar14 >> 7;
        if (uVar13 == 0) {
          if ((int)plVar3[3] + lVar4 <= lVar1) goto LAB_004119f1;
          uVar7 = 1;
          local_4a = (byte)iVar2;
        }
        else {
          iVar12 = 1;
          uVar11 = uVar13;
          do {
            iVar12 = iVar12 + 1;
            uVar11 = uVar11 >> 7;
          } while (uVar11 != 0);
          if ((int)plVar3[3] + lVar4 < iVar12 + lVar1) goto LAB_004119f1;
          if (uVar14 < 0x4000) {
            uVar7 = 2;
            local_49 = (byte)iVar2 & 0x7f;
            local_4a = (byte)uVar13 | 0x80;
          }
          else {
            uVar7 = putVarint64();
          }
        }
        local_68._0_8_ = lVar10;
        local_78._8_4_ = iVar15;
        vdbePmaWriteBlob(local_88,&local_4a,uVar7);
        vdbePmaWriteBlob(local_88,*(undefined8 *)(lVar9 + 0x28),iVar2);
        uVar14 = (ulong)(uint)local_78._8_4_;
        lVar10 = local_68._0_8_;
        uVar8 = vdbeMergeEngineStep(plVar3[1],local_94);
        uVar13 = (ulong)uVar8;
      } while (uVar8 == 0);
      vdbePmaWriterFinish(local_88,plVar3 + 8);
      plVar3[5] = plVar3[7];
      plVar3[6] = plVar3[8];
      if (plVar3[2] == plVar3[6]) {
        *(undefined4 *)((long)plVar3 + 0x1c) = 1;
      }
    }
LAB_00411976:
    vdbePmaReaderClear(param_1);
  }
LAB_00411980:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar13;
  }
LAB_00411acb:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

