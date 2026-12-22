
ulong accessPayload(long param_1,uint param_2,int param_3,long param_4,int param_5)

{
  uint uVar1;
  ushort uVar2;
  uint uVar3;
  long *plVar4;
  long lVar5;
  ulong uVar6;
  void *__s;
  undefined8 uVar7;
  long lVar8;
  uint uVar9;
  int iVar10;
  long in_FS_OFFSET;
  bool bVar11;
  bool bVar12;
  long local_78;
  int local_70;
  uint local_4c;
  long local_48;
  long local_40;
  
  uVar7 = 0x11327;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar8 = *(long *)(param_1 + 0x88);
  if (*(ushort *)(param_1 + 0x56) < *(ushort *)(lVar8 + 0x18)) {
    plVar4 = *(long **)(param_1 + 0x20);
    getCellInfo();
    lVar5 = *(long *)(param_1 + 0x38);
    uVar2 = *(ushort *)(param_1 + 0x44);
    if ((ulong)((int)plVar4[7] - (uint)uVar2) < (ulong)(lVar5 - *(long *)(lVar8 + 0x50))) {
      uVar7 = 0x11336;
    }
    else {
      if (param_2 < uVar2) {
        if ((uint)uVar2 < param_2 + param_3) {
          iVar10 = uVar2 - param_2;
          local_70 = (param_2 - uVar2) + param_3;
          bVar12 = iVar10 != param_3;
        }
        else {
          bVar12 = false;
          local_70 = 0;
          iVar10 = param_3;
        }
        uVar6 = copyPayload(lVar5 + (ulong)param_2,param_4,iVar10,param_5,
                            *(undefined8 *)(lVar8 + 0x70));
        local_78 = param_4 + iVar10;
        bVar11 = (bool)((int)uVar6 == 0 & bVar12);
        param_2 = 0;
      }
      else {
        param_2 = param_2 - uVar2;
        bVar11 = param_3 != 0;
        uVar6 = 0;
        local_78 = param_4;
        local_70 = param_3;
        bVar12 = bVar11;
      }
      if (!bVar11) goto LAB_00453b80;
      lVar8 = *(long *)(param_1 + 0x10);
      uVar1 = (int)plVar4[7] - 4;
      uVar9 = *(uint *)(lVar5 + (ulong)*(ushort *)(param_1 + 0x44));
      uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
      local_4c = uVar9;
      if ((*(byte *)(param_1 + 1) & 4) == 0) {
        uVar3 = (((int)plVar4[7] + -5 + *(int *)(param_1 + 0x40)) -
                (uint)*(ushort *)(param_1 + 0x44)) / uVar1;
        if (lVar8 == 0) {
LAB_00453c50:
          __s = (void *)sqlite3Realloc();
          if (__s == (void *)0x0) {
            uVar6 = 7;
            goto LAB_00453b80;
          }
          *(void **)(param_1 + 0x10) = __s;
        }
        else {
          iVar10 = (*DAT_004d9198)();
          __s = *(void **)(param_1 + 0x10);
          if (iVar10 < (int)(uVar3 * 4)) goto LAB_00453c50;
        }
        memset(__s,0,(long)(int)uVar3 << 2);
        *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) | 4;
LAB_00453c99:
        iVar10 = 0;
      }
      else {
        iVar10 = (int)((ulong)param_2 / (ulong)uVar1);
        if (*(int *)(lVar8 + ((ulong)param_2 / (ulong)uVar1) * 4) == 0) goto LAB_00453c99;
        local_4c = *(uint *)(lVar8 + (long)iVar10 * 4);
        param_2 = param_2 % uVar1;
        uVar9 = local_4c;
      }
      lVar8 = (long)iVar10 * 4;
      if (uVar9 != 0) {
        do {
          if (*(uint *)(plVar4 + 8) < uVar9) {
LAB_00453b55:
            uVar7 = 0x11374;
            goto LAB_00453b61;
          }
          while( true ) {
            lVar8 = lVar8 + 4;
            lVar5 = *(long *)(param_1 + 0x10);
            *(uint *)(lVar5 + -4 + lVar8) = uVar9;
            if (param_2 < uVar1) break;
            uVar3 = *(uint *)(lVar5 + lVar8);
            param_2 = param_2 - uVar1;
            if (uVar3 == 0) {
              uVar6 = getOverflowPage(plVar4,uVar9,0,&local_4c);
              goto LAB_00453d36;
            }
            local_4c = uVar3;
            uVar9 = uVar3;
            if (*(uint *)(plVar4 + 8) < uVar3) goto LAB_00453b55;
          }
          iVar10 = 0;
          if (uVar1 < param_2 + local_70) {
            iVar10 = (param_2 - uVar1) + local_70;
            local_70 = uVar1 - param_2;
          }
          uVar6 = (**(code **)(*plVar4 + 0x108))(*plVar4,uVar9,&local_48,param_5 * 2 ^ 2);
          if ((int)uVar6 != 0) goto LAB_00453b80;
          uVar9 = **(uint **)(local_48 + 8);
          local_4c = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18
          ;
          uVar6 = copyPayload((long)*(uint **)(local_48 + 8) + (ulong)(param_2 + 4),local_78,
                              local_70,param_5);
          if (local_48 != 0) {
            sqlite3PagerUnrefNotNull();
            uVar6 = uVar6 & 0xffffffff;
          }
          if (iVar10 == 0) goto LAB_00453b80;
          local_78 = local_78 + local_70;
          param_2 = 0;
          local_70 = iVar10;
LAB_00453d36:
          if ((int)uVar6 != 0) goto LAB_00453b80;
          uVar9 = local_4c;
        } while (local_4c != 0);
        bVar12 = local_70 != 0;
      }
      if (!bVar12) {
        uVar6 = 0;
        goto LAB_00453b80;
      }
      uVar7 = 0x113c9;
    }
  }
LAB_00453b61:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar7,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  uVar6 = 0xb;
LAB_00453b80:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}

