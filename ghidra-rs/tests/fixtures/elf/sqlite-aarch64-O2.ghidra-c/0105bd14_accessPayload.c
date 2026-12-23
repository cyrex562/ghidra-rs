
/* WARNING: Removing unreachable block (ram,0x0105be44) */

int accessPayload(long param_1,uint param_2,int param_3,____u8 param_4,int param_5)

{
  int iVar1;
  int iVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  ____u8 dest;
  ____u8 puVar7;
  ____const_u8 src;
  undefined8 uVar8;
  uint uVar9;
  long lVar10;
  long *plVar11;
  undefined4 uVar12;
  code *pcVar13;
  undefined8 uVar14;
  long lVar15;
  long lVar16;
  uint *puVar17;
  long *plVar18;
  long lVar19;
  uint uVar20;
  long local_70;
  uint local_64;
  
  lVar16 = *(long *)(param_1 + 0x88);
  if (*(ushort *)(lVar16 + 0x18) <= *(ushort *)(param_1 + 0x56)) {
    uVar8 = 0x11327;
    goto LAB_0105c158;
  }
  plVar18 = *(long **)(param_1 + 0x20);
  getCellInfo();
  lVar19 = *(long *)(param_1 + 0x38);
  uVar3 = *(ushort *)(param_1 + 0x44);
  uVar9 = (uint)uVar3;
  if ((ulong)((int)plVar18[7] - uVar9) < (ulong)(lVar19 - *(long *)(lVar16 + 0x50))) {
    uVar8 = 0x11336;
    goto LAB_0105c158;
  }
  uVar20 = param_2 - uVar9;
  if (param_2 < uVar9) {
    puVar7 = (____u8)(lVar19 + (ulong)param_2);
    iVar1 = uVar3 - param_2;
    if (param_3 + param_2 <= (uint)uVar3) {
      iVar1 = param_3;
    }
    if (param_5 == 0) {
      dest = param_4;
LAB_0105be80:
      memcpyFast(dest,puVar7,(long)iVar1);
      iVar6 = 0;
    }
    else {
      lVar16 = *(long *)(lVar16 + 0x70);
      lVar10 = *(long *)(lVar16 + 0x28);
      if (((*(ushort *)(lVar16 + 0x34) >> 2 & 1) != 0) &&
         (*(uint *)(lVar16 + 0x30) <= *(uint *)(lVar10 + 0x20))) {
        if (*(int *)(lVar10 + 0x80) != 0) {
          iVar6 = subjournalPageIfRequired();
          goto LAB_0105be6c;
        }
LAB_0105be74:
        dest = puVar7;
        puVar7 = param_4;
        goto LAB_0105be80;
      }
      iVar6 = *(int *)(lVar10 + 0x30);
      if (iVar6 == 0) {
        if (*(uint *)(lVar10 + 0xc0) < *(uint *)(lVar10 + 0xb8)) {
          iVar6 = pagerWriteLargeSector();
        }
        else {
          iVar6 = pager_write();
        }
LAB_0105be6c:
        if (iVar6 == 0) goto LAB_0105be74;
      }
    }
    uVar20 = 0;
    param_4 = param_4 + iVar1;
    param_3 = param_3 - iVar1;
    if (iVar6 == 0) goto LAB_0105be9c;
  }
  else {
    iVar6 = 0;
LAB_0105be9c:
    if (param_3 != 0) {
      uVar9 = *(uint *)(lVar19 + (ulong)*(ushort *)(param_1 + 0x44));
      uVar4 = (int)plVar18[7] - 4;
      uVar9 = (uVar9 & 0xff00ff00) >> 8 | (uVar9 & 0xff00ff) << 8;
      uVar9 = uVar9 >> 0x10 | uVar9 << 0x10;
      local_64 = uVar9;
      if ((*(byte *)(param_1 + 1) >> 2 & 1) == 0) {
        uVar5 = 0;
        if (uVar4 != 0) {
          uVar5 = ((((int)plVar18[7] - (uint)*(ushort *)(param_1 + 0x44)) + *(int *)(param_1 + 0x40)
                   ) - 5) / uVar4;
        }
        puVar7 = (____u8)0x0;
        if (*(long *)(param_1 + 0x10) == 0) {
LAB_0105befc:
          puVar7 = (____u8)sqlite3Realloc(puVar7,-(ulong)((uVar5 & 0x7fffffff) >> 0x1e) &
                                                 0xfffffffc00000000 | (ulong)(uVar5 << 1) << 2);
          if (puVar7 == (____u8)0x0) {
            return 7;
          }
          *(____u8 *)(param_1 + 0x10) = puVar7;
        }
        else {
          iVar6 = (*DAT_01118580)();
          puVar7 = *(____u8 *)(param_1 + 0x10);
          if (iVar6 < (int)(uVar5 * 4)) goto LAB_0105befc;
        }
        fastMemset(puVar7,0,-(ulong)(uVar5 >> 0x1f) & 0xfffffffc00000000 | (ulong)uVar5 << 2);
        *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) | 4;
joined_r0x0105bf64:
        lVar16 = 0;
      }
      else {
        uVar5 = 0;
        if (uVar4 != 0) {
          uVar5 = uVar20 / uVar4;
        }
        if (*(int *)(*(long *)(param_1 + 0x10) + (ulong)uVar5 * 4) == 0) goto joined_r0x0105bf64;
        uVar20 = uVar20 - uVar5 * uVar4;
        uVar9 = *(uint *)(*(long *)(param_1 + 0x10) + (long)(int)uVar5 * 4);
        lVar16 = (long)(int)uVar5;
        local_64 = uVar9;
      }
      if (uVar9 != 0) {
        lVar16 = lVar16 << 2;
        uVar12 = 2;
        if (param_5 != 0) {
          uVar12 = 0;
        }
        do {
          if (*(uint *)(plVar18 + 8) < uVar9) {
            uVar8 = 0x11374;
            goto LAB_0105c158;
          }
          lVar19 = *(long *)(param_1 + 0x10);
          *(uint *)(lVar19 + lVar16) = uVar9;
          if (uVar20 < uVar4) {
            iVar1 = uVar4 - uVar20;
            if (uVar20 + param_3 <= uVar4) {
              iVar1 = param_3;
            }
            iVar6 = (**(code **)(*plVar18 + 0x108))(*plVar18,uVar9,&local_70,uVar12);
            if (iVar6 == 0) {
              puVar17 = *(uint **)(local_70 + 8);
              uVar9 = (*puVar17 & 0xff00ff00) >> 8 | (*puVar17 & 0xff00ff) << 8;
              local_64 = uVar9 >> 0x10 | uVar9 << 0x10;
              if (param_5 == 0) {
                src = (____const_u8)((long)puVar17 + (ulong)(uVar20 + 4));
                puVar7 = param_4;
LAB_0105c0a0:
                memcpyFast(puVar7,src,(long)iVar1);
                iVar6 = 0;
              }
              else {
                lVar19 = *(long *)(local_70 + 0x28);
                if (((*(ushort *)(local_70 + 0x34) >> 2 & 1) != 0) &&
                   (*(uint *)(local_70 + 0x30) <= *(uint *)(lVar19 + 0x20))) {
                  if (*(int *)(lVar19 + 0x80) != 0) {
                    iVar6 = subjournalPageIfRequired();
                    goto LAB_0105c08c;
                  }
LAB_0105c094:
                  puVar7 = (____u8)((long)puVar17 + (ulong)(uVar20 + 4));
                  src = param_4;
                  goto LAB_0105c0a0;
                }
                iVar6 = *(int *)(lVar19 + 0x30);
                if (iVar6 == 0) {
                  if (*(uint *)(lVar19 + 0xc0) < *(uint *)(lVar19 + 0xb8)) {
                    iVar6 = pagerWriteLargeSector();
                  }
                  else {
                    iVar6 = pager_write();
                  }
LAB_0105c08c:
                  if (iVar6 == 0) goto LAB_0105c094;
                }
              }
              if (local_70 != 0) {
                if ((*(ushort *)(local_70 + 0x34) >> 5 & 1) == 0) {
                  sqlite3PcacheRelease();
                }
                else {
                  lVar19 = *(long *)(local_70 + 0x28);
                  iVar2 = *(int *)(local_70 + 0x30);
                  uVar8 = *(undefined8 *)(local_70 + 8);
                  lVar10 = *(long *)(lVar19 + 0xc0);
                  plVar11 = *(long **)(lVar19 + 0x48);
                  lVar15 = *plVar11;
                  uVar14 = *(undefined8 *)(lVar19 + 0xa8);
                  *(int *)(lVar19 + 0x98) = *(int *)(lVar19 + 0x98) + -1;
                  pcVar13 = *(code **)(lVar15 + 0x90);
                  *(long *)(lVar19 + 0xa8) = local_70;
                  *(undefined8 *)(local_70 + 0x20) = uVar14;
                  (*pcVar13)(plVar11,lVar10 * (ulong)(iVar2 - 1),uVar8);
                }
              }
              uVar20 = 0;
            }
            param_3 = param_3 - iVar1;
            if (param_3 == 0) {
              return iVar6;
            }
            param_4 = param_4 + iVar1;
          }
          else {
            uVar5 = *(uint *)(lVar19 + lVar16 + 4);
            if (uVar5 == 0) {
              iVar6 = getOverflowPage(plVar18,uVar9,0,&local_64);
              uVar20 = uVar20 - uVar4;
            }
            else {
              iVar6 = 0;
              uVar20 = uVar20 - uVar4;
              local_64 = uVar5;
            }
          }
          if (iVar6 != 0) goto LAB_0105c128;
          lVar16 = lVar16 + 4;
          uVar9 = local_64;
        } while (local_64 != 0);
      }
      iVar6 = 0;
    }
  }
LAB_0105c128:
  if (iVar6 != 0) {
    return iVar6;
  }
  if (param_3 == 0) {
    return 0;
  }
  uVar8 = 0x113c9;
LAB_0105c158:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar8,&DAT_01004379);
  return 0xb;
}

