
ulong sqlite3BtreeCreateTable(long *param_1,int *param_2,ulong param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  ulong uVar7;
  long lVar8;
  undefined8 uVar9;
  undefined1 uVar10;
  undefined4 uVar11;
  uint uVar12;
  long *plVar13;
  long *plVar14;
  long lVar15;
  code *pcVar16;
  long lVar17;
  undefined8 uVar18;
  int iVar19;
  long lVar20;
  undefined4 local_80;
  char local_7c [4];
  long local_78;
  int local_6c;
  uint local_68;
  int local_64;
  long local_60;
  long local_58;
  
  lVar8 = *param_1;
  plVar14 = (long *)param_1[1];
  plVar14[1] = lVar8;
  if (*(char *)((long)plVar14 + 0x21) == '\0') {
    uVar7 = allocateBtreePage(plVar14,&local_60,&local_64,1,0);
    if ((int)uVar7 != 0) {
      return uVar7;
    }
    local_68 = 0;
    lVar8 = local_60;
LAB_0106e4f0:
    uVar11 = 10;
    if ((param_3 & 1) != 0) {
      uVar11 = 0xd;
    }
    zeroPage(lVar8,uVar11);
    lVar8 = *(long *)(lVar8 + 0x70);
    if (lVar8 != 0) {
      if ((*(ushort *)(lVar8 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar15 = *(long *)(lVar8 + 0x28);
        iVar19 = *(int *)(lVar8 + 0x30);
        uVar9 = *(undefined8 *)(lVar8 + 8);
        lVar17 = *(long *)(lVar15 + 0xc0);
        plVar14 = *(long **)(lVar15 + 0x48);
        lVar20 = *plVar14;
        uVar18 = *(undefined8 *)(lVar15 + 0xa8);
        *(int *)(lVar15 + 0x98) = *(int *)(lVar15 + 0x98) + -1;
        pcVar16 = *(code **)(lVar20 + 0x90);
        *(long *)(lVar15 + 0xa8) = lVar8;
        *(undefined8 *)(lVar8 + 0x20) = uVar18;
        (*pcVar16)(plVar14,lVar17 * (ulong)(iVar19 - 1),uVar9);
      }
    }
    uVar7 = 0;
    *param_2 = local_64;
  }
  else {
    for (lVar15 = plVar14[2]; lVar15 != 0; lVar15 = *(long *)(lVar15 + 0x28)) {
      *(byte *)(lVar15 + 1) = *(byte *)(lVar15 + 1) & 0xfb;
    }
    plVar14[1] = lVar8;
    uVar6 = *(uint *)(*(long *)(plVar14[3] + 0x50) + 0x34);
    uVar6 = (uVar6 & 0xff00ff00) >> 8 | (uVar6 & 0xff00ff) << 8;
    uVar6 = uVar6 >> 0x10 | uVar6 << 0x10;
    if (*(uint *)(plVar14 + 8) < uVar6) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12501,&DAT_01004379);
      return 0xb;
    }
    uVar3 = 0;
    if (*(uint *)((long)plVar14 + 0x34) != 0) {
      uVar3 = sqlite3PendingByte / *(uint *)((long)plVar14 + 0x34);
    }
LAB_0106e548:
    do {
      uVar12 = uVar6;
      uVar6 = uVar12 + 1;
      if (uVar6 < 2) {
        if (uVar6 == 0) goto LAB_0106e548;
      }
      else {
        uVar4 = 0;
        if (*(uint *)((long)plVar14 + 0x34) != 0) {
          uVar4 = sqlite3PendingByte / *(uint *)((long)plVar14 + 0x34);
        }
        uVar1 = *(uint *)(plVar14 + 7) / 5 + 1;
        uVar5 = 0;
        if (uVar1 != 0) {
          uVar5 = (uVar12 - 1) / uVar1;
        }
        iVar19 = 2;
        if (uVar5 * uVar1 + 1 == uVar4) {
          iVar19 = 3;
        }
        if (uVar6 == iVar19 + uVar5 * uVar1) goto LAB_0106e548;
      }
    } while (uVar12 == uVar3);
    iVar19 = uVar12 + 1;
    local_64 = iVar19;
    uVar7 = allocateBtreePage(plVar14,&local_78,&local_6c,uVar12 + 1,1);
    local_68 = (uint)uVar7;
    if (local_68 != 0) {
      return uVar7;
    }
    if (local_6c - 1U == uVar12) {
      local_60 = local_78;
      lVar8 = local_78;
      local_68 = 0;
    }
    else {
      local_7c[0] = '\0';
      local_80 = 0;
      uVar7 = 0;
      if (plVar14[2] != 0) {
        uVar7 = saveCursorsOnList(plVar14[2],0,0);
      }
      if (local_78 != 0) {
        uVar7 = uVar7 & 0xffffffff;
        lVar8 = *(long *)(local_78 + 0x70);
        if ((*(ushort *)(lVar8 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar15 = *(long *)(lVar8 + 0x28);
          iVar2 = *(int *)(lVar8 + 0x30);
          uVar9 = *(undefined8 *)(lVar8 + 8);
          lVar17 = *(long *)(lVar15 + 0xc0);
          plVar13 = *(long **)(lVar15 + 0x48);
          lVar20 = *plVar13;
          uVar18 = *(undefined8 *)(lVar15 + 0xa8);
          *(int *)(lVar15 + 0x98) = *(int *)(lVar15 + 0x98) + -1;
          pcVar16 = *(code **)(lVar20 + 0x90);
          *(long *)(lVar15 + 0xa8) = lVar8;
          *(undefined8 *)(lVar8 + 0x20) = uVar18;
          (*pcVar16)(plVar13,lVar17 * (ulong)(iVar2 - 1),uVar9);
        }
      }
      if ((int)uVar7 != 0) {
        return uVar7;
      }
      uVar7 = (**(code **)(*plVar14 + 0x108))(*plVar14,uVar12 + 1,&local_58,0);
      if ((int)uVar7 != 0) {
        return uVar7;
      }
      lVar8 = *(long *)(local_58 + 0x10);
      if (*(int *)(lVar8 + 4) - 1U != uVar12) {
        uVar9 = *(undefined8 *)(local_58 + 8);
        *(long *)(lVar8 + 0x70) = local_58;
        *(int *)(lVar8 + 4) = iVar19;
        uVar10 = 100;
        if (uVar12 != 0) {
          uVar10 = 0;
        }
        *(long **)(lVar8 + 0x48) = plVar14;
        *(undefined8 *)(lVar8 + 0x50) = uVar9;
        *(undefined1 *)(lVar8 + 9) = uVar10;
      }
      local_60 = lVar8;
      uVar6 = ptrmapGet(plVar14,iVar19,local_7c,&local_80);
      if ((byte)(local_7c[0] - 1U) < 2) {
        uVar7 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12531,&DAT_01004379);
LAB_0106e83c:
        releasePage(lVar8);
        return uVar7;
      }
      uVar7 = (ulong)uVar6;
      if (uVar6 != 0) goto LAB_0106e83c;
      uVar6 = relocatePage(plVar14,lVar8,local_7c[0],local_80,local_6c,0);
      releasePage(lVar8);
      if (uVar6 != 0) {
        return (ulong)uVar6;
      }
      uVar7 = btreeGetPage(plVar14,iVar19,&local_60,0);
      lVar8 = local_60;
      if ((int)uVar7 != 0) {
        return uVar7;
      }
      uVar6 = sqlite3PagerWrite(*(undefined8 *)(local_60 + 0x70));
      local_68 = uVar6;
      if (uVar6 != 0) {
        releasePage(lVar8);
        return (ulong)uVar6;
      }
    }
    ptrmapPut(plVar14,iVar19,1,0,&local_68);
    uVar7 = (ulong)local_68;
    if (local_68 == 0) {
      uVar7 = sqlite3BtreeUpdateMeta(param_1,4,iVar19);
      local_68 = (uint)uVar7;
      if (local_68 == 0) goto LAB_0106e4f0;
    }
    if (lVar8 != 0) {
      uVar7 = uVar7 & 0xffffffff;
      lVar8 = *(long *)(lVar8 + 0x70);
      if ((*(ushort *)(lVar8 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar15 = *(long *)(lVar8 + 0x28);
        iVar19 = *(int *)(lVar8 + 0x30);
        uVar9 = *(undefined8 *)(lVar8 + 8);
        lVar17 = *(long *)(lVar15 + 0xc0);
        plVar14 = *(long **)(lVar15 + 0x48);
        lVar20 = *plVar14;
        uVar18 = *(undefined8 *)(lVar15 + 0xa8);
        *(int *)(lVar15 + 0x98) = *(int *)(lVar15 + 0x98) + -1;
        pcVar16 = *(code **)(lVar20 + 0x90);
        *(long *)(lVar15 + 0xa8) = lVar8;
        *(undefined8 *)(lVar8 + 0x20) = uVar18;
        (*pcVar16)(plVar14,lVar17 * (ulong)(iVar19 - 1),uVar9);
      }
    }
  }
  return uVar7;
}

