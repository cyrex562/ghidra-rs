
int relocatePage(long *param_1,long param_2,uint param_3,int param_4,undefined4 param_5,int param_6)

{
  bool bVar1;
  int iVar2;
  ushort uVar3;
  int iVar4;
  long lVar5;
  undefined8 uVar6;
  undefined1 uVar7;
  short sVar8;
  uint uVar9;
  uint uVar10;
  long lVar11;
  long *plVar12;
  ulong uVar13;
  byte bVar14;
  ____u8 dest;
  uint *puVar15;
  long lVar16;
  long *plVar17;
  undefined8 *puVar18;
  uint local_70;
  int local_6c;
  long local_68;
  
  uVar9 = *(uint *)(param_2 + 4);
  if (uVar9 < 3) {
    uVar6 = 0x10e9f;
    goto LAB_0105d364;
  }
  lVar16 = *param_1;
  puVar18 = *(undefined8 **)(param_2 + 0x70);
  if (*(char *)(lVar16 + 0x10) != '\0') {
    lVar11 = puVar18[5];
    if (((*(ushort *)((long)puVar18 + 0x34) >> 2 & 1) == 0) ||
       (*(uint *)(lVar11 + 0x20) < *(uint *)(puVar18 + 6))) {
      if (*(int *)(lVar11 + 0x30) != 0) {
        return *(int *)(lVar11 + 0x30);
      }
      if (*(uint *)(lVar11 + 0xc0) < *(uint *)(lVar11 + 0xb8)) {
        iVar4 = pagerWriteLargeSector();
      }
      else {
        iVar4 = pager_write(puVar18);
      }
    }
    else {
      if (*(int *)(lVar11 + 0x80) == 0) goto LAB_0105d400;
      iVar4 = subjournalPageIfRequired(puVar18);
    }
    if (iVar4 != 0) {
      return iVar4;
    }
  }
LAB_0105d400:
  uVar3 = *(ushort *)((long)puVar18 + 0x34);
  if ((uVar3 >> 1 & 1) != 0) {
    iVar4 = subjournalPageIfRequired(puVar18);
    if (iVar4 != 0) {
      return iVar4;
    }
    uVar3 = *(ushort *)((long)puVar18 + 0x34);
  }
  local_70 = 0;
  if ((param_6 == 0) && ((uVar3 >> 3 & 1) != 0)) {
    local_70 = *(uint *)(puVar18 + 6);
  }
  *(ushort *)((long)puVar18 + 0x34) = uVar3 & 0xfff7;
  lVar11 = (*DAT_01118628)(*(undefined8 *)(*(long *)(lVar16 + 0x118) + 0x40),param_5,0);
  if (lVar11 == 0) {
    bVar14 = 0;
    plVar17 = (long *)0x0;
  }
  else {
    plVar17 = *(long **)(lVar11 + 8);
    lVar5 = *(long *)(lVar16 + 0x118);
    if (*plVar17 == 0) {
      plVar17 = (long *)pcacheFetchFinishWithInit(lVar5,param_5,lVar11);
      if (plVar17 == (long *)0x0) {
        bVar14 = 0;
        goto LAB_0105d680;
      }
      sVar8 = *(short *)((long)plVar17 + 0x36);
    }
    else {
      *(int *)(lVar5 + 0x18) = *(int *)(lVar5 + 0x18) + 1;
      sVar8 = *(short *)((long)plVar17 + 0x36) + 1;
      *(short *)((long)plVar17 + 0x36) = sVar8;
    }
    if (1 < sVar8) {
      if ((*(ushort *)((long)plVar17 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease(plVar17);
      }
      else {
        lVar16 = plVar17[5];
        *(int *)(lVar16 + 0x98) = *(int *)(lVar16 + 0x98) + -1;
        plVar17[4] = *(long *)(lVar16 + 0xa8);
        *(long **)(lVar16 + 0xa8) = plVar17;
        (**(code **)(**(long **)(lVar16 + 0x48) + 0x90))
                  (*(long **)(lVar16 + 0x48),*(long *)(lVar16 + 0xc0) * (ulong)((int)plVar17[6] - 1)
                   ,plVar17[1]);
      }
      uVar6 = 0xe990;
LAB_0105d364:
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar6,&DAT_01004379);
      return 0xb;
    }
    *(ushort *)((long)puVar18 + 0x34) =
         *(ushort *)((long)puVar18 + 0x34) | *(ushort *)((long)plVar17 + 0x34) & 8;
    plVar12 = (long *)plVar17[3];
    if (*(char *)(lVar16 + 0x10) == '\0') {
      if ((*(ushort *)((long)plVar17 + 0x34) >> 1 & 1) != 0) {
        lVar11 = plVar17[8];
        if ((long *)plVar12[2] == plVar17) {
          plVar12[2] = lVar11;
        }
        lVar5 = plVar17[7];
        if (lVar5 == 0) {
          plVar12[1] = lVar11;
          if (lVar11 != 0) goto LAB_0105d628;
          *plVar12 = 0;
          *(undefined1 *)((long)plVar12 + 0x2d) = 2;
        }
        else {
          *(long *)(lVar5 + 0x40) = lVar11;
          if (lVar11 == 0) {
            *plVar12 = lVar5;
          }
          else {
LAB_0105d628:
            *(long *)(lVar11 + 0x38) = lVar5;
          }
        }
      }
      bVar14 = 1;
      *(int *)(plVar12 + 3) = (int)plVar12[3] + -1;
      (*DAT_01118630)(plVar12[8],*plVar17,1);
    }
    else {
      iVar4 = *(int *)(lVar16 + 0x20) + 1;
      (*DAT_01118638)(plVar12[8],*plVar17,(int)plVar17[6],iVar4);
      *(int *)(plVar17 + 6) = iVar4;
      if (((*(ushort *)((long)plVar17 + 0x34) ^ 0xffff) & 10) == 0) {
        plVar12 = (long *)plVar17[3];
        lVar11 = plVar17[8];
        if ((long *)plVar12[2] == plVar17) {
          plVar12[2] = lVar11;
        }
        lVar5 = plVar17[7];
        if (lVar5 == 0) {
          plVar12[1] = lVar11;
          if (lVar11 != 0) goto LAB_0105d608;
          *(undefined1 *)((long)plVar12 + 0x2d) = 2;
          plVar17[7] = 0;
          plVar17[8] = 0;
LAB_0105d664:
          plVar12[1] = (long)plVar17;
          if (*(char *)((long)plVar12 + 0x2c) != '\0') {
            *(undefined1 *)((long)plVar12 + 0x2d) = 1;
          }
        }
        else {
          *(long *)(lVar5 + 0x40) = lVar11;
          if (lVar11 == 0) {
            plVar17[8] = 0;
          }
          else {
LAB_0105d608:
            *(long *)(lVar11 + 0x38) = lVar5;
            lVar5 = *plVar12;
            plVar17[7] = lVar5;
            plVar17[8] = 0;
            if (lVar5 == 0) goto LAB_0105d664;
          }
          *(long **)(lVar5 + 0x40) = plVar17;
        }
        *plVar12 = (long)plVar17;
      }
      bVar14 = 1;
    }
  }
LAB_0105d680:
  iVar4 = *(int *)(puVar18 + 6);
  (*DAT_01118638)(*(undefined8 *)(puVar18[3] + 0x40),*puVar18,iVar4,param_5);
  uVar3 = *(ushort *)((long)puVar18 + 0x34);
  *(undefined4 *)(puVar18 + 6) = param_5;
  if (((uVar3 ^ 0xffff) & 10) == 0) {
    plVar12 = (long *)puVar18[3];
    lVar11 = puVar18[8];
    if ((undefined8 *)plVar12[2] == puVar18) {
      plVar12[2] = lVar11;
    }
    lVar5 = puVar18[7];
    if (lVar5 == 0) {
      plVar12[1] = lVar11;
      if (lVar11 != 0) goto LAB_0105d6f4;
      *(undefined1 *)((long)plVar12 + 0x2d) = 2;
      puVar18[7] = 0;
      puVar18[8] = 0;
LAB_0105d718:
      plVar12[1] = (long)puVar18;
      if (*(char *)((long)plVar12 + 0x2c) != '\0') {
        *(undefined1 *)((long)plVar12 + 0x2d) = 1;
      }
    }
    else {
      *(long *)(lVar5 + 0x40) = lVar11;
      if (lVar11 == 0) {
        puVar18[8] = 0;
      }
      else {
LAB_0105d6f4:
        *(long *)(lVar11 + 0x38) = lVar5;
        lVar5 = *plVar12;
        puVar18[7] = lVar5;
        puVar18[8] = 0;
        if (lVar5 == 0) goto LAB_0105d718;
      }
      *(undefined8 **)(lVar5 + 0x40) = puVar18;
    }
    *plVar12 = (long)puVar18;
  }
  if ((uVar3 & 0x11) != 0) {
    *(ushort *)((long)puVar18 + 0x34) = uVar3 & 0xffef;
    if ((uVar3 & 1) != 0) {
      plVar12 = (long *)puVar18[3];
      puVar18[8] = 0;
      *(ushort *)((long)puVar18 + 0x34) = uVar3 & 0xffef ^ 3;
      lVar11 = *plVar12;
      puVar18[7] = lVar11;
      if (lVar11 == 0) {
        plVar12[1] = (long)puVar18;
        if (*(char *)((long)plVar12 + 0x2c) != '\0') {
          *(undefined1 *)((long)plVar12 + 0x2d) = 1;
        }
      }
      else {
        *(undefined8 **)(lVar11 + 0x40) = puVar18;
      }
      *plVar12 = (long)puVar18;
      if (((uVar3 >> 3 & 1) == 0) && (plVar12[2] == 0)) {
        plVar12[2] = (long)puVar18;
      }
    }
  }
  bVar1 = (bool)(bVar14 ^ 1);
  if (*(char *)(lVar16 + 0x10) == '\0') {
    bVar1 = true;
  }
  if (bVar1) goto joined_r0x0105d864;
  (*DAT_01118638)(*(undefined8 *)(plVar17[3] + 0x40),*plVar17,(int)plVar17[6],iVar4);
  uVar3 = *(ushort *)((long)plVar17 + 0x34);
  *(int *)(plVar17 + 6) = iVar4;
  if (((uVar3 ^ 0xffff) & 10) == 0) {
    plVar12 = (long *)plVar17[3];
    lVar11 = plVar17[8];
    if ((long *)plVar12[2] == plVar17) {
      plVar12[2] = lVar11;
    }
    lVar5 = plVar17[7];
    if (lVar5 == 0) {
      plVar12[1] = lVar11;
      if (lVar11 != 0) goto LAB_0105d818;
      *(undefined1 *)((long)plVar12 + 0x2d) = 2;
      plVar17[7] = 0;
      plVar17[8] = 0;
LAB_0105d83c:
      plVar12[1] = (long)plVar17;
      if (*(char *)((long)plVar12 + 0x2c) != '\0') {
        *(undefined1 *)((long)plVar12 + 0x2d) = 1;
      }
    }
    else {
      *(long *)(lVar5 + 0x40) = lVar11;
      if (lVar11 == 0) {
        plVar17[8] = 0;
      }
      else {
LAB_0105d818:
        *(long *)(lVar11 + 0x38) = lVar5;
        lVar5 = *plVar12;
        plVar17[7] = lVar5;
        plVar17[8] = 0;
        if (lVar5 == 0) goto LAB_0105d83c;
      }
      *(long **)(lVar5 + 0x40) = plVar17;
    }
    *plVar12 = (long)plVar17;
  }
  if ((uVar3 >> 5 & 1) == 0) {
    sqlite3PcacheRelease(plVar17);
  }
  else {
    lVar11 = plVar17[5];
    *(int *)(lVar11 + 0x98) = *(int *)(lVar11 + 0x98) + -1;
    plVar17[4] = *(long *)(lVar11 + 0xa8);
    *(long **)(lVar11 + 0xa8) = plVar17;
    (**(code **)(**(long **)(lVar11 + 0x48) + 0x90))
              (*(long **)(lVar11 + 0x48),*(long *)(lVar11 + 0xc0) * (ulong)(iVar4 - 1),plVar17[1]);
  }
joined_r0x0105d864:
  if (local_70 != 0) {
    iVar4 = (**(code **)(lVar16 + 0x108))(lVar16,local_70,&local_68,0);
    if (iVar4 != 0) {
      if (*(uint *)(lVar16 + 0x24) < local_70) {
        return iVar4;
      }
      puVar15 = *(uint **)(lVar16 + 0x40);
      if (puVar15 == (uint *)0x0) {
        return iVar4;
      }
      dest = *(____u8 *)(lVar16 + 0x110);
      local_70 = local_70 - 1;
      do {
        uVar9 = puVar15[2];
        if (uVar9 == 0) {
          if (*puVar15 < 0xf81) {
            *(byte *)((long)puVar15 + (ulong)(local_70 >> 3) + 0x10) =
                 *(byte *)((long)puVar15 + (ulong)(local_70 >> 3) + 0x10) &
                 ((byte)(1 << (ulong)(local_70 & 7)) ^ 0xff);
            return iVar4;
          }
          memcpyFast(dest,(____const_u8)(puVar15 + 4),0x1f0);
          uVar9 = 0;
          lVar16 = 0;
          puVar15[1] = 0;
          puVar15[6] = 0;
          puVar15[7] = 0;
          puVar15[4] = 0;
          puVar15[5] = 0;
          puVar15[10] = 0;
          puVar15[0xb] = 0;
          puVar15[8] = 0;
          puVar15[9] = 0;
          puVar15[0xe] = 0;
          puVar15[0xf] = 0;
          puVar15[0xc] = 0;
          puVar15[0xd] = 0;
          puVar15[0x12] = 0;
          puVar15[0x13] = 0;
          puVar15[0x10] = 0;
          puVar15[0x11] = 0;
          puVar15[0x16] = 0;
          puVar15[0x17] = 0;
          puVar15[0x14] = 0;
          puVar15[0x15] = 0;
          puVar15[0x1a] = 0;
          puVar15[0x1b] = 0;
          puVar15[0x18] = 0;
          puVar15[0x19] = 0;
          puVar15[0x1e] = 0;
          puVar15[0x1f] = 0;
          puVar15[0x1c] = 0;
          puVar15[0x1d] = 0;
          puVar15[0x22] = 0;
          puVar15[0x23] = 0;
          puVar15[0x20] = 0;
          puVar15[0x21] = 0;
          puVar15[0x26] = 0;
          puVar15[0x27] = 0;
          puVar15[0x24] = 0;
          puVar15[0x25] = 0;
          puVar15[0x2a] = 0;
          puVar15[0x2b] = 0;
          puVar15[0x28] = 0;
          puVar15[0x29] = 0;
          puVar15[0x2e] = 0;
          puVar15[0x2f] = 0;
          puVar15[0x2c] = 0;
          puVar15[0x2d] = 0;
          puVar15[0x32] = 0;
          puVar15[0x33] = 0;
          puVar15[0x30] = 0;
          puVar15[0x31] = 0;
          puVar15[0x36] = 0;
          puVar15[0x37] = 0;
          puVar15[0x34] = 0;
          puVar15[0x35] = 0;
          puVar15[0x3a] = 0;
          puVar15[0x3b] = 0;
          puVar15[0x38] = 0;
          puVar15[0x39] = 0;
          puVar15[0x3e] = 0;
          puVar15[0x3f] = 0;
          puVar15[0x3c] = 0;
          puVar15[0x3d] = 0;
          puVar15[0x42] = 0;
          puVar15[0x43] = 0;
          puVar15[0x40] = 0;
          puVar15[0x41] = 0;
          puVar15[0x46] = 0;
          puVar15[0x47] = 0;
          puVar15[0x44] = 0;
          puVar15[0x45] = 0;
          puVar15[0x4a] = 0;
          puVar15[0x4b] = 0;
          puVar15[0x48] = 0;
          puVar15[0x49] = 0;
          puVar15[0x4e] = 0;
          puVar15[0x4f] = 0;
          puVar15[0x4c] = 0;
          puVar15[0x4d] = 0;
          puVar15[0x52] = 0;
          puVar15[0x53] = 0;
          puVar15[0x50] = 0;
          puVar15[0x51] = 0;
          puVar15[0x56] = 0;
          puVar15[0x57] = 0;
          puVar15[0x54] = 0;
          puVar15[0x55] = 0;
          puVar15[0x5a] = 0;
          puVar15[0x5b] = 0;
          puVar15[0x58] = 0;
          puVar15[0x59] = 0;
          puVar15[0x5e] = 0;
          puVar15[0x5f] = 0;
          puVar15[0x5c] = 0;
          puVar15[0x5d] = 0;
          puVar15[0x62] = 0;
          puVar15[99] = 0;
          puVar15[0x60] = 0;
          puVar15[0x61] = 0;
          puVar15[0x66] = 0;
          puVar15[0x67] = 0;
          puVar15[100] = 0;
          puVar15[0x65] = 0;
          puVar15[0x6a] = 0;
          puVar15[0x6b] = 0;
          puVar15[0x68] = 0;
          puVar15[0x69] = 0;
          puVar15[0x6e] = 0;
          puVar15[0x6f] = 0;
          puVar15[0x6c] = 0;
          puVar15[0x6d] = 0;
          puVar15[0x72] = 0;
          puVar15[0x73] = 0;
          puVar15[0x70] = 0;
          puVar15[0x71] = 0;
          puVar15[0x76] = 0;
          puVar15[0x77] = 0;
          puVar15[0x74] = 0;
          puVar15[0x75] = 0;
          puVar15[0x7a] = 0;
          puVar15[0x7b] = 0;
          puVar15[0x78] = 0;
          puVar15[0x79] = 0;
          puVar15[0x7e] = 0;
          puVar15[0x7f] = 0;
          puVar15[0x7c] = 0;
          puVar15[0x7d] = 0;
          do {
            iVar2 = *(int *)(dest + lVar16 * 4);
            if ((iVar2 != 0) && (iVar2 != local_70 + 1)) {
              uVar9 = uVar9 + 1;
              puVar15[1] = uVar9;
              uVar13 = (ulong)((iVar2 - 1U) % 0x7c);
              uVar10 = puVar15[uVar13 + 4];
              while (uVar10 != 0) {
                uVar10 = 0;
                if ((int)uVar13 + 1U < 0x7c) {
                  uVar10 = (int)uVar13 + 1;
                }
                uVar13 = (ulong)uVar10;
                uVar10 = puVar15[uVar13 + 4];
              }
              puVar15[uVar13 + 4] = *(uint *)(dest + lVar16 * 4);
            }
            lVar16 = lVar16 + 1;
          } while (lVar16 != 0x7c);
          return iVar4;
        }
        uVar10 = 0;
        if (uVar9 != 0) {
          uVar10 = local_70 / uVar9;
        }
        local_70 = local_70 - uVar10 * uVar9;
        puVar15 = *(uint **)(puVar15 + (ulong)uVar10 * 2 + 4);
      } while (puVar15 != (uint *)0x0);
      return iVar4;
    }
    uVar3 = *(ushort *)(local_68 + 0x34);
    uVar10 = uVar3 | 8;
    *(short *)(local_68 + 0x34) = (short)uVar10;
    if ((uVar3 & 0x11) != 0) {
      uVar10 = uVar3 & 0xffffffef | 8;
      *(ushort *)(local_68 + 0x34) = (ushort)uVar10;
      if ((uVar3 & 1) != 0) {
        plVar17 = *(long **)(local_68 + 0x18);
        *(undefined8 *)(local_68 + 0x40) = 0;
        *(ushort *)(local_68 + 0x34) = (ushort)uVar10 ^ 3;
        lVar16 = *plVar17;
        *(long *)(local_68 + 0x38) = lVar16;
        if (lVar16 == 0) {
          plVar17[1] = local_68;
          if (*(char *)((long)plVar17 + 0x2c) != '\0') {
            *(undefined1 *)((long)plVar17 + 0x2d) = 1;
          }
        }
        else {
          *(long *)(lVar16 + 0x40) = local_68;
        }
        *plVar17 = local_68;
        uVar10 = (uint)*(ushort *)(local_68 + 0x34);
      }
    }
    if ((uVar10 >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar16 = *(long *)(local_68 + 0x28);
      *(int *)(lVar16 + 0x98) = *(int *)(lVar16 + 0x98) + -1;
      *(undefined8 *)(local_68 + 0x20) = *(undefined8 *)(lVar16 + 0xa8);
      *(long *)(lVar16 + 0xa8) = local_68;
      (**(code **)(**(long **)(lVar16 + 0x48) + 0x90))
                (*(long **)(lVar16 + 0x48),
                 *(long *)(lVar16 + 0xc0) * (ulong)(*(int *)(local_68 + 0x30) - 1),
                 *(undefined8 *)(local_68 + 8));
    }
  }
  local_6c = 0;
  *(undefined4 *)(param_2 + 4) = param_5;
  if ((param_3 & 0xfb) == 1) {
    iVar4 = setChildPtrmaps(param_2);
    if (iVar4 != 0) {
      return iVar4;
    }
    if ((param_3 & 0xff) == 1) {
      return 0;
    }
  }
  else {
    uVar10 = (**(uint **)(param_2 + 0x50) & 0xff00ff00) >> 8 |
             (**(uint **)(param_2 + 0x50) & 0xff00ff) << 8;
    uVar10 = uVar10 >> 0x10 | uVar10 << 0x10;
    if ((uVar10 != 0) && (ptrmapPut(param_1,uVar10,4,param_5,&local_6c), local_6c != 0)) {
      return local_6c;
    }
  }
  iVar4 = (**(code **)(*param_1 + 0x108))(*param_1,param_4,&local_68,0);
  if (iVar4 != 0) {
    return iVar4;
  }
  lVar16 = *(long *)(local_68 + 0x10);
  if (param_4 == *(int *)(lVar16 + 4)) {
    local_68 = *(long *)(lVar16 + 0x70);
  }
  else {
    uVar6 = *(undefined8 *)(local_68 + 8);
    *(long *)(lVar16 + 0x70) = local_68;
    *(int *)(lVar16 + 4) = param_4;
    *(long **)(lVar16 + 0x48) = param_1;
    *(undefined8 *)(lVar16 + 0x50) = uVar6;
    uVar7 = 100;
    if (param_4 != 1) {
      uVar7 = 0;
    }
    *(undefined1 *)(lVar16 + 9) = uVar7;
  }
  iVar4 = sqlite3PagerWrite(local_68);
  if (iVar4 != 0) {
    releasePage(lVar16);
    return iVar4;
  }
  iVar4 = modifyPagePointer(lVar16,uVar9,param_5,param_3);
  local_6c = iVar4;
  releasePage(lVar16);
  if (iVar4 == 0) {
    ptrmapPut(param_1,param_5,param_3,param_4,&local_6c);
    return local_6c;
  }
  return iVar4;
}

