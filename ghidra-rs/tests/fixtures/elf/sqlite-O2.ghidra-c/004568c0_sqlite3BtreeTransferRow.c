
int sqlite3BtreeTransferRow(long param_1,long param_2,ulong param_3)

{
  ushort uVar1;
  ushort uVar2;
  long lVar3;
  byte *pbVar4;
  uint *puVar5;
  long lVar6;
  uint uVar7;
  int iVar8;
  long lVar9;
  void *pvVar10;
  uint uVar11;
  ulong __n;
  undefined8 uVar12;
  uint uVar13;
  uint *__src;
  uint uVar14;
  ulong uVar15;
  size_t __n_00;
  long in_FS_OFFSET;
  uint local_98;
  uint *local_90;
  uint *local_78;
  long local_70;
  int local_58;
  uint local_54;
  long local_50;
  long local_48;
  long local_40;
  
  lVar3 = *(long *)(param_1 + 0x20);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = 0;
  pbVar4 = *(byte **)(lVar3 + 0x88);
  getCellInfo(param_2);
  uVar13 = *(uint *)(param_2 + 0x40);
  if (uVar13 < 0x80) {
    *pbVar4 = (byte)uVar13;
    lVar9 = 1;
  }
  else if (uVar13 < 0x4000) {
    pbVar4[1] = (byte)uVar13 & 0x7f;
    lVar9 = 2;
    *pbVar4 = (byte)(uVar13 >> 7) | 0x80;
  }
  else {
    iVar8 = putVarint64(pbVar4);
    lVar9 = (long)iVar8;
  }
  local_90 = (uint *)(pbVar4 + lVar9);
  if (*(long *)(param_1 + 0x80) == 0) {
    if (param_3 < 0x80) {
      *(byte *)local_90 = (byte)param_3;
      lVar9 = 1;
    }
    else if (param_3 < 0x4000) {
      *(byte *)((long)local_90 + 1) = (byte)param_3 & 0x7f;
      *(byte *)local_90 = (byte)(param_3 >> 7) | 0x80;
      lVar9 = 2;
    }
    else {
      iVar8 = putVarint64(local_90,param_3);
      lVar9 = (long)iVar8;
    }
    local_90 = (uint *)((long)local_90 + lVar9);
  }
  uVar1 = *(ushort *)(param_2 + 0x44);
  __n = (ulong)uVar1;
  __src = *(uint **)(param_2 + 0x38);
  puVar5 = *(uint **)(*(long *)(param_2 + 0x88) + 0x58);
  if (puVar5 < (uint *)((long)__src + __n)) {
    uVar12 = 0x123c6;
LAB_00456d32:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar12,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    local_58 = 0xb;
    goto LAB_00456bbe;
  }
  local_98 = *(uint *)(param_2 + 0x40);
  lVar9 = *(long *)(param_1 + 0x88);
  uVar13 = (uint)uVar1;
  uVar2 = *(ushort *)(lVar9 + 0xe);
  if ((uVar1 == local_98) && (uVar1 < uVar2)) {
    local_58 = 0;
    pvVar10 = memcpy(local_90,__src,__n);
    *(uint *)(lVar3 + 0x90) = ((int)pvVar10 - (int)*(undefined8 *)(lVar3 + 0x88)) + (uint)uVar1;
    goto LAB_00456bbe;
  }
  lVar6 = **(long **)(param_2 + 0x20);
  local_50 = 0;
  if ((ulong)uVar2 < (ulong)local_98) {
    uVar15 = (ulong)*(ushort *)(lVar9 + 0x10);
    uVar7 = (uint)*(ushort *)(lVar9 + 0x10) +
            (int)((long)(local_98 - uVar15) %
                 (long)(ulong)(*(int *)(*(long *)(lVar9 + 0x48) + 0x38) - 4));
    if ((int)uVar7 <= (int)(uint)uVar2) {
      uVar15 = (ulong)uVar7;
    }
    iVar8 = ((int)local_90 - (int)*(undefined8 *)(lVar3 + 0x88)) + (uint)uVar15;
    if (local_98 <= (uint)uVar15) goto LAB_00456c5b;
    *(int *)(lVar3 + 0x90) = iVar8 + 4;
    local_78 = (uint *)(uVar15 + (long)local_90);
    if (uVar1 < local_98) goto LAB_004569f6;
LAB_00456c74:
    uVar7 = 0;
  }
  else {
    uVar15 = (ulong)local_98;
    iVar8 = ((int)local_90 - (int)*(undefined8 *)(lVar3 + 0x88)) + local_98;
LAB_00456c5b:
    local_78 = (uint *)0x0;
    *(int *)(lVar3 + 0x90) = iVar8;
    if (local_98 <= uVar1) goto LAB_00456c74;
LAB_004569f6:
    if (puVar5 < (uint *)((long)__src + __n + 4)) {
      uVar12 = 0x123dd;
      goto LAB_00456d32;
    }
    uVar7 = *(uint *)((long)__src + __n);
    uVar7 = uVar7 >> 0x18 | (uVar7 & 0xff0000) >> 8 | (uVar7 & 0xff00) << 8 | uVar7 << 0x18;
  }
  local_70 = 0;
  do {
    uVar14 = (uint)uVar15;
    local_98 = local_98 - uVar14;
    if (uVar13 != 0) goto LAB_00456c12;
    while (uVar14 = (uint)uVar15, uVar14 != 0) {
      do {
        if (local_50 != 0) {
          sqlite3PagerUnrefNotNull();
        }
        local_50 = 0;
        local_58 = (**(code **)(lVar6 + 0x108))(lVar6,uVar7,&local_50,2);
        if (local_58 != 0) goto LAB_00456b90;
        uVar13 = **(uint **)(local_50 + 8);
        __src = *(uint **)(local_50 + 8) + 1;
        uVar7 = uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 | uVar13 << 0x18;
        uVar13 = *(int *)(*(long *)(param_2 + 0x20) + 0x38) - 4;
      } while (uVar13 == 0);
LAB_00456c12:
      uVar11 = uVar14;
      if (uVar13 <= uVar14) {
        uVar11 = uVar13;
      }
      __n_00 = (size_t)(int)uVar11;
      memcpy(local_90,__src,__n_00);
      local_90 = (uint *)((long)local_90 + __n_00);
      uVar13 = uVar13 - uVar11;
      __src = (uint *)((long)__src + __n_00);
      uVar15 = (ulong)(uVar14 - uVar11);
    }
    if ((local_58 == 0) && (local_98 != 0)) {
      if (local_78 != (uint *)0x0) {
        local_48 = 0;
        local_58 = allocateBtreePage(lVar3,&local_48,&local_54,0,0);
        *local_78 = local_54 >> 0x18 | (local_54 & 0xff0000) >> 8 | (local_54 & 0xff00) << 8 |
                    local_54 << 0x18;
        if (*(char *)(lVar3 + 0x21) == '\0') {
          if (local_70 != 0) goto LAB_00456ac0;
        }
        else if (local_70 != 0) {
          ptrmapPut(lVar3,local_54,4,*(undefined4 *)(local_70 + 4));
LAB_00456ac0:
          sqlite3PagerUnrefNotNull(*(undefined8 *)(local_70 + 0x70));
        }
        local_70 = local_48;
        if (local_48 != 0) {
          local_78 = *(uint **)(local_48 + 0x50);
          *local_78 = 0;
          local_90 = local_78 + 1;
          uVar14 = *(int *)(lVar3 + 0x38) - 4;
          if (local_98 < uVar14) {
            uVar14 = local_98;
          }
          uVar15 = (ulong)uVar14;
        }
      }
    }
    else {
LAB_00456b90:
      if (local_98 == 0) break;
    }
  } while (local_58 == 0);
  if (local_70 != 0) {
    sqlite3PagerUnrefNotNull(*(undefined8 *)(local_70 + 0x70));
  }
  if (local_50 != 0) {
    sqlite3PagerUnrefNotNull();
  }
LAB_00456bbe:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_58;
}

