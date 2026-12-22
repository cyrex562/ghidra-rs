
ulong pager_playback_one_page(long param_1,long *param_2,long param_3,uint param_4,int param_5)

{
  byte *pbVar1;
  ushort uVar2;
  void *__src;
  void *__dest;
  undefined8 uVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  ulong uVar10;
  long lVar11;
  long *plVar12;
  ulong uVar13;
  ulong uVar14;
  long in_FS_OFFSET;
  long local_50;
  uint local_44;
  long local_40;
  
  plVar12 = *(long **)(param_1 + 0x58);
  if (param_4 != 0) {
    plVar12 = *(long **)(param_1 + 0x50);
  }
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  __src = *(void **)(param_1 + 0x110);
  uVar6 = (**(code **)(*plVar12 + 0x10))(plVar12,&local_44,4,*param_2);
  uVar4 = local_44;
  uVar13 = (ulong)uVar6;
  if (uVar6 != 0) goto LAB_00451dc0;
  uVar6 = (**(code **)(*plVar12 + 0x10))(plVar12,__src,*(undefined4 *)(param_1 + 0xc0),*param_2 + 4)
  ;
  uVar13 = (ulong)uVar6;
  if (uVar6 != 0) goto LAB_00451dc0;
  lVar11 = *(long *)(param_1 + 0xc0) + 4 + (long)(int)(param_4 * 4) + *param_2;
  *param_2 = lVar11;
  if (uVar4 != 0) {
    uVar6 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
    uVar14 = (ulong)uVar6;
    if ((int)((long)sqlite3PendingByte / *(long *)(param_1 + 0xc0)) + 1U != uVar6) {
      if (*(uint *)(param_1 + 0x20) < uVar6) goto LAB_00451dc0;
      if (param_3 == 0) {
        uVar9 = 0;
        if (param_4 == 0) {
          if (uVar4 == 0x1000000) goto LAB_004520b0;
          if (*(long *)(param_1 + 0x120) == 0) {
            local_50 = sqlite3PagerLookup(param_1,uVar14,
                                          (long)sqlite3PendingByte % *(long *)(param_1 + 0xc0));
            uVar14 = (ulong)uVar6;
            uVar13 = 0;
            goto LAB_00452170;
          }
          local_50 = 0;
          goto LAB_00451faa;
        }
LAB_00451fc8:
        uVar8 = (**(code **)(*plVar12 + 0x10))(plVar12,&local_44,4,lVar11 + -4);
        if (uVar8 != 0) goto LAB_004520a0;
        uVar14 = (ulong)uVar6;
        uVar13 = (ulong)uVar9;
        if (param_5 == 0) {
          uVar6 = *(uint *)(param_1 + 0x38);
          uVar8 = *(int *)(param_1 + 0xc0) - 200;
          uVar10 = (ulong)uVar8;
          while (0 < (int)uVar8) {
            pbVar1 = (byte *)((long)__src + uVar10);
            uVar10 = uVar10 - 200;
            uVar6 = uVar6 + *pbVar1;
            uVar8 = (uint)uVar10;
          }
          if ((local_44 >> 0x18 | (local_44 & 0xff0000) >> 8 | (local_44 & 0xff00) << 8 |
              local_44 << 0x18) != uVar6) goto LAB_00451f70;
        }
        if (param_3 != 0) goto LAB_00451e16;
        if (uVar4 == 0x1000000) goto LAB_004520b0;
        if (*(long *)(param_1 + 0x120) == 0) goto LAB_0045213e;
        local_50 = 0;
LAB_00452066:
        uVar6 = 1;
        if (*(char *)(param_1 + 0xb) == '\0') {
LAB_00452071:
          uVar6 = (uint)(*param_2 <= *(long *)(param_1 + 0x68));
        }
        plVar12 = *(long **)(param_1 + 0x48);
        lVar11 = *plVar12;
        if (lVar11 != 0) {
LAB_00451e90:
          bVar5 = (byte)uVar6 & 1;
          goto LAB_00451e93;
        }
        goto LAB_0045208f;
      }
      iVar7 = sqlite3BitvecTestNotNull(param_3,uVar14);
      uVar6 = (uint)uVar14;
      uVar9 = (uint)uVar13;
      if (iVar7 != 0) goto LAB_00451dc0;
      if (param_4 != 0) goto LAB_00451fc8;
LAB_00451e16:
      uVar8 = sqlite3BitvecSet(param_3,uVar14 & 0xffffffff);
      uVar14 = uVar14 & 0xffffffff;
      uVar13 = (ulong)uVar9;
      if (uVar8 != 0) {
LAB_004520a0:
        uVar13 = (ulong)uVar8;
        goto LAB_00451dc0;
      }
      if (uVar4 == 0x1000000) {
LAB_004520b0:
        if (*(ushort *)(param_1 + 0xb2) != (ushort)*(byte *)((long)__src + 0x14)) {
          *(ushort *)(param_1 + 0xb2) = (ushort)*(byte *)((long)__src + 0x14);
        }
      }
      uVar9 = (uint)uVar13;
      if (*(long *)(param_1 + 0x120) == 0) {
LAB_0045213e:
        local_50 = sqlite3PagerLookup(param_1,uVar14);
        uVar13 = (ulong)uVar9;
        if (param_4 != 0) goto LAB_00452066;
LAB_00452170:
        uVar6 = (uint)uVar13;
        if (local_50 == 0) goto LAB_00451faa;
        plVar12 = *(long **)(param_1 + 0x48);
        lVar11 = *plVar12;
        if (lVar11 != 0) {
          uVar6 = *(byte *)(local_50 + 0x34) >> 3 & 1 ^ 1;
          goto LAB_00451e90;
        }
      }
      else {
        local_50 = 0;
        if (param_4 != 0) {
          if (*(char *)(param_1 + 0xb) == '\0') goto LAB_00452071;
          plVar12 = *(long **)(param_1 + 0x48);
          lVar11 = *plVar12;
          uVar6 = param_4;
          if (lVar11 == 0) goto LAB_00451dc0;
          goto LAB_00451e90;
        }
LAB_00451faa:
        plVar12 = *(long **)(param_1 + 0x48);
        bVar5 = 1;
        lVar11 = *plVar12;
        if (lVar11 == 0) {
LAB_00451ec0:
          *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) | 2;
          uVar6 = (**(code **)(param_1 + 0x108))(param_1,uVar14,&local_50,1);
          *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) & 0xfd;
          uVar13 = (ulong)uVar6;
          if (uVar6 != 0) goto LAB_00451dc0;
          uVar2 = *(ushort *)(local_50 + 0x34);
          uVar6 = 0;
          if ((uVar2 & 0x11) != 0) {
            if ((uVar2 & 1) != 0) {
              *(ushort *)(local_50 + 0x34) = uVar2 & 0xffef ^ 3;
              pcacheManageDirtyList(local_50,2);
              goto LAB_0045208f;
            }
            *(ushort *)(local_50 + 0x34) = uVar2 & 0xffef;
          }
        }
        else {
LAB_00451e93:
          uVar6 = (uint)uVar13;
          if (((byte)(*(char *)(param_1 + 0x15) - 1U) < 3) || (bVar5 == 0)) {
            if ((param_4 & 1) == 0) {
              if (local_50 != 0) goto LAB_00451f10;
              goto LAB_00451ec0;
            }
          }
          else {
            uVar6 = (uint)uVar14;
            uVar9 = (**(code **)(lVar11 + 0x18))
                              (plVar12,__src,*(long *)(param_1 + 0xc0),
                               (ulong)(uVar6 - 1) * *(long *)(param_1 + 0xc0));
            uVar13 = (ulong)uVar9;
            if (*(uint *)(param_1 + 0x28) < uVar6) {
              *(uint *)(param_1 + 0x28) = uVar6;
            }
            if (*(long *)(param_1 + 0x70) != 0) {
              backupUpdate(*(long *)(param_1 + 0x70),uVar14,__src);
              uVar13 = (ulong)uVar9;
            }
          }
LAB_0045208f:
          uVar6 = (uint)uVar13;
          if (local_50 == 0) goto LAB_00451dc0;
        }
      }
LAB_00451f10:
      __dest = *(void **)(local_50 + 8);
      memcpy(__dest,__src,*(size_t *)(param_1 + 0xc0));
      (**(code **)(param_1 + 0x100))(local_50);
      if (uVar4 == 0x1000000) {
        uVar3 = *(undefined8 *)((long)__dest + 0x20);
        *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)((long)__dest + 0x18);
        *(undefined8 *)(param_1 + 0x90) = uVar3;
      }
      sqlite3PcacheRelease(local_50);
      uVar13 = (ulong)uVar6;
      goto LAB_00451dc0;
    }
  }
LAB_00451f70:
  uVar13 = 0x65;
LAB_00451dc0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar13 & 0xffffffff;
}

