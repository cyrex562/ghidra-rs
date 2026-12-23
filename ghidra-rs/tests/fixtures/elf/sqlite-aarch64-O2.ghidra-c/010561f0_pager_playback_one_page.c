
ulong pager_playback_one_page(long param_1,long *param_2,uint *param_3,int param_4,int param_5)

{
  ____const_u8 puVar1;
  ____const_u8 puVar2;
  byte *pbVar3;
  ulong uVar4;
  ____const_u8 puVar5;
  ____const_u8 puVar6;
  ____const_u8 puVar7;
  ____const_u8 puVar8;
  ____const_u8 puVar9;
  ____const_u8 puVar10;
  ____const_u8 puVar11;
  ____const_u8 puVar12;
  ____const_u8 puVar13;
  ____const_u8 puVar14;
  ____const_u8 puVar15;
  ____const_u8 puVar16;
  ____const_u8 puVar17;
  ____const_u8 puVar18;
  uint uVar19;
  uint uVar20;
  undefined1 auVar21 [16];
  uint3 uVar22;
  uint3 uVar23;
  uint3 uVar24;
  uint3 uVar25;
  bool bVar26;
  ulong uVar27;
  uint uVar28;
  uint *puVar29;
  ulong uVar30;
  long lVar31;
  uint uVar32;
  ulong uVar33;
  uint uVar34;
  ____const_u8 puVar35;
  long lVar36;
  ____const_u8 puVar37;
  ____const_u8 puVar38;
  ____const_u8 puVar39;
  ____const_u8 puVar40;
  ____const_u8 puVar41;
  ____const_u8 puVar42;
  ____const_u8 puVar43;
  ____const_u8 puVar44;
  ____const_u8 puVar45;
  ____const_u8 puVar46;
  ____const_u8 puVar47;
  ____const_u8 puVar48;
  ____const_u8 puVar49;
  ____const_u8 puVar50;
  ____const_u8 puVar51;
  ____const_u8 src;
  ____u8 dest;
  long *plVar52;
  int iVar53;
  int iVar55;
  undefined8 uVar54;
  int iVar56;
  int iVar57;
  int iVar58;
  int iVar59;
  int iVar60;
  int iVar61;
  int iVar62;
  int iVar63;
  int iVar64;
  int iVar65;
  int iVar66;
  int iVar67;
  int iVar68;
  int iVar69;
  int iVar70;
  byte bVar72;
  int iVar71;
  int iVar73;
  int iVar74;
  int iVar75;
  int iVar76;
  int iVar77;
  int iVar78;
  int iVar79;
  int iVar80;
  int iVar81;
  int iVar82;
  int iVar83;
  int iVar84;
  int iVar85;
  int iVar86;
  int local_5c;
  long local_58;
  
  lVar31 = 0x58;
  if (param_4 != 0) {
    lVar31 = 0x50;
  }
  plVar52 = *(long **)(param_1 + lVar31);
  src = *(____const_u8 *)(param_1 + 0x110);
  uVar27 = (**(code **)(*plVar52 + 0x10))(plVar52,&local_58,4,*param_2);
  if ((int)uVar27 != 0) {
    return uVar27;
  }
  uVar27 = (**(code **)(*plVar52 + 0x10))(plVar52,src,*(undefined4 *)(param_1 + 0xc0),*param_2 + 4);
  if ((int)uVar27 != 0) {
    return uVar27;
  }
  uVar20 = ((uint)local_58 & 0xff00ff00) >> 8 | ((uint)local_58 & 0xff00ff) << 8;
  uVar20 = uVar20 >> 0x10 | uVar20 << 0x10;
  lVar31 = *(long *)(param_1 + 0xc0) + *param_2 + (ulong)(param_4 * 4 + 4);
  *param_2 = lVar31;
  if (uVar20 == 0) {
    return 0x65;
  }
  iVar53 = 0;
  if (*(long *)(param_1 + 0xc0) != 0) {
    iVar53 = (int)((long)sqlite3PendingByte / *(long *)(param_1 + 0xc0));
  }
  if (uVar20 == iVar53 + 1U) {
    return 0x65;
  }
  if (*(uint *)(param_1 + 0x20) < uVar20) {
    return 0;
  }
  if ((param_3 != (uint *)0x0) && (uVar28 = uVar20 - 1, uVar28 < *param_3)) {
    puVar29 = param_3;
    do {
      uVar34 = puVar29[2];
      if (uVar34 == 0) {
        if (*puVar29 < 0xf81) {
          if ((*(byte *)((long)puVar29 + (ulong)(uVar28 >> 3) + 0x10) >> (ulong)(uVar28 & 7) & 1) !=
              0) {
            return 0;
          }
        }
        else {
          uVar34 = puVar29[(ulong)(uVar28 % 0x7c) + 4];
          if (uVar34 != 0) {
            uVar32 = uVar28 % 0x7c;
            do {
              if (uVar34 == uVar28 + 1) {
                return 0;
              }
              uVar19 = 0;
              if (uVar32 != 0x7b) {
                uVar19 = uVar32 + 1;
              }
              uVar34 = puVar29[(ulong)uVar19 + 4];
              uVar32 = uVar19;
            } while (uVar34 != 0);
          }
        }
        break;
      }
      uVar32 = 0;
      if (uVar34 != 0) {
        uVar32 = uVar28 / uVar34;
      }
      uVar28 = uVar28 - uVar32 * uVar34;
      puVar29 = *(uint **)(puVar29 + (ulong)uVar32 * 2 + 4);
    } while (puVar29 != (uint *)0x0);
  }
  if (param_4 != 0) {
    uVar27 = read32bits(plVar52,lVar31 + -4,&local_5c);
    if ((int)uVar27 != 0) {
      return uVar27;
    }
    if (param_5 == 0) {
      iVar53 = *(int *)(param_1 + 0x38);
      uVar28 = *(int *)(param_1 + 0xc0) - 200;
      uVar27 = (ulong)uVar28;
      if (0 < (int)uVar28) {
        uVar33 = 0;
        if (199 < uVar27) {
          uVar33 = uVar27 - 200;
        }
        if (0xaf0 < uVar33) {
          auVar21._8_8_ = 0;
          auVar21._0_8_ = uVar33 + 199;
          uVar4 = SUB168(auVar21 * ZEXT816(0x147ae147ae147af),8) + 1;
          if (uVar33 < 0x1771) {
            uVar30 = 0;
          }
          else {
            iVar56 = 0;
            iVar57 = 0;
            iVar58 = 0;
            iVar59 = 0;
            iVar60 = 0;
            iVar61 = 0;
            iVar62 = 0;
            iVar63 = 0;
            iVar64 = 0;
            iVar65 = 0;
            iVar66 = 0;
            iVar67 = 0;
            iVar68 = 0;
            iVar69 = 0;
            uVar30 = uVar4 & 0x3ffffe0;
            iVar70 = 0;
            iVar71 = 0;
            iVar73 = 0;
            iVar74 = 0;
            iVar79 = 0;
            iVar80 = 0;
            iVar81 = 0;
            iVar82 = 0;
            puVar35 = src + (uVar27 - 3000);
            iVar75 = 0;
            iVar76 = 0;
            iVar77 = 0;
            iVar78 = 0;
            iVar83 = 0;
            iVar84 = 0;
            iVar85 = 0;
            iVar86 = 0;
            uVar33 = uVar4 & 0x3ffffe0;
            iVar55 = 0;
            do {
              puVar1 = puVar35 + 3000;
              puVar51 = puVar35 + -0x708;
              puVar6 = puVar35 + 0xaf0;
              puVar2 = puVar35 + 0x578;
              puVar5 = puVar35 + -200;
              puVar7 = puVar35 + 0x4b0;
              puVar50 = puVar35 + -400;
              puVar37 = puVar35 + -2000;
              puVar8 = puVar35 + 0xa28;
              puVar9 = puVar35 + 1000;
              puVar38 = puVar35 + -600;
              puVar44 = puVar35 + -0x898;
              puVar10 = puVar35 + 0x960;
              puVar11 = puVar35 + 800;
              puVar45 = puVar35 + -800;
              puVar39 = puVar35 + -0x960;
              uVar33 = uVar33 - 0x20;
              puVar12 = puVar35 + 0x898;
              puVar13 = puVar35 + 600;
              puVar40 = puVar35 + -1000;
              puVar46 = puVar35 + -0xa28;
              puVar14 = puVar35 + 2000;
              puVar15 = puVar35 + 400;
              puVar47 = puVar35 + -0x4b0;
              puVar41 = puVar35 + -0xaf0;
              puVar16 = puVar35 + 0x708;
              puVar17 = puVar35 + 200;
              puVar42 = puVar35 + -0x578;
              puVar48 = puVar35 + -3000;
              puVar18 = puVar35 + 0x640;
              puVar49 = puVar35 + -0x640;
              puVar43 = puVar35 + -0xc80;
              bVar72 = *puVar35;
              puVar35 = puVar35 + -0x1900;
              uVar22 = CONCAT12(*puVar8,CONCAT11(*puVar6,*puVar1));
              uVar23 = CONCAT12(*puVar9,CONCAT11(*puVar7,*puVar2));
              uVar24 = CONCAT12(*puVar38,CONCAT11(*puVar50,*puVar5));
              uVar25 = CONCAT12(*puVar44,CONCAT11(*puVar37,*puVar51));
              iVar62 = iVar62 + (CONCAT12(*puVar14,(ushort)*puVar12) & 0xffff);
              iVar63 = iVar63 + (uint)*puVar14;
              iVar64 = iVar64 + (uint)*puVar16;
              iVar65 = iVar65 + (uint)*puVar18;
              iVar53 = iVar53 + (uVar22 & 0xff);
              iVar55 = iVar55 + ((uVar22 & 0xff00) >> 8);
              iVar56 = iVar56 + (uint)*puVar8;
              iVar57 = iVar57 + (uint)*puVar10;
              iVar66 = iVar66 + (CONCAT12(*puVar15,(ushort)*puVar13) & 0xffff);
              iVar67 = iVar67 + (uint)*puVar15;
              iVar68 = iVar68 + (uint)*puVar17;
              iVar69 = iVar69 + (uint)bVar72;
              iVar58 = iVar58 + (uVar23 & 0xff);
              iVar59 = iVar59 + ((uVar23 & 0xff00) >> 8);
              iVar60 = iVar60 + (uint)*puVar9;
              iVar61 = iVar61 + (uint)*puVar11;
              iVar79 = iVar79 + (CONCAT12(*puVar47,(ushort)*puVar40) & 0xffff);
              iVar80 = iVar80 + (uint)*puVar47;
              iVar81 = iVar81 + (uint)*puVar42;
              iVar82 = iVar82 + (uint)*puVar49;
              iVar83 = iVar83 + (CONCAT12(*puVar41,(ushort)*puVar46) & 0xffff);
              iVar84 = iVar84 + (uint)*puVar41;
              iVar85 = iVar85 + (uint)*puVar48;
              iVar86 = iVar86 + (uint)*puVar43;
              iVar70 = iVar70 + (uVar24 & 0xff);
              iVar71 = iVar71 + ((uVar24 & 0xff00) >> 8);
              iVar73 = iVar73 + (uint)*puVar38;
              iVar74 = iVar74 + (uint)*puVar45;
              iVar75 = iVar75 + (uVar25 & 0xff);
              iVar76 = iVar76 + ((uVar25 & 0xff00) >> 8);
              iVar77 = iVar77 + (uint)*puVar44;
              iVar78 = iVar78 + (uint)*puVar39;
            } while (uVar33 != 0);
            iVar53 = iVar70 + iVar53 + iVar75 + iVar58 + iVar79 + iVar62 + iVar83 + iVar66 +
                     iVar71 + iVar55 + iVar76 + iVar59 + iVar80 + iVar63 + iVar84 + iVar67 +
                     iVar73 + iVar56 + iVar77 + iVar60 + iVar81 + iVar64 + iVar85 + iVar68 +
                     iVar74 + iVar57 + iVar78 + iVar61 + iVar82 + iVar65 + iVar86 + iVar69;
            if (uVar4 == uVar30) goto LAB_010566a0;
            if (((uint)uVar4 >> 4 & 1) == 0) {
              uVar27 = uVar27 + (long)(int)uVar30 * -200;
              goto LAB_01056690;
            }
          }
          iVar56 = 0;
          iVar57 = 0;
          uVar33 = uVar4 & 0x3fffff0;
          lVar36 = uVar27 + uVar30 * -200;
          iVar58 = 0;
          iVar59 = 0;
          iVar60 = 0;
          iVar61 = 0;
          iVar62 = 0;
          iVar63 = 0;
          iVar64 = 0;
          iVar65 = 0;
          iVar66 = 0;
          iVar67 = 0;
          iVar68 = 0;
          iVar69 = 0;
          uVar27 = uVar27 + (long)(int)uVar33 * -200;
          lVar31 = uVar30 - uVar33;
          iVar55 = 0;
          puVar35 = src + lVar36 + -3000;
          do {
            puVar1 = puVar35 + 0x578;
            puVar2 = puVar35 + 3000;
            puVar5 = puVar35 + 0x4b0;
            puVar6 = puVar35 + 0xaf0;
            lVar31 = lVar31 + 0x10;
            puVar7 = puVar35 + 1000;
            puVar8 = puVar35 + 0xa28;
            puVar9 = puVar35 + 800;
            puVar10 = puVar35 + 0x960;
            puVar11 = puVar35 + 600;
            puVar12 = puVar35 + 0x898;
            puVar13 = puVar35 + 400;
            puVar14 = puVar35 + 2000;
            puVar15 = puVar35 + 200;
            puVar16 = puVar35 + 0x708;
            puVar17 = puVar35 + 0x640;
            bVar72 = *puVar35;
            puVar35 = puVar35 + -0xc80;
            iVar66 = iVar66 + (CONCAT12(*puVar13,(ushort)*puVar11) & 0xffff);
            iVar67 = iVar67 + (uint)*puVar13;
            iVar68 = iVar68 + (uint)*puVar15;
            iVar69 = iVar69 + (uint)bVar72;
            iVar62 = iVar62 + (CONCAT12(*puVar14,(ushort)*puVar12) & 0xffff);
            iVar63 = iVar63 + (uint)*puVar14;
            iVar64 = iVar64 + (uint)*puVar16;
            iVar65 = iVar65 + (uint)*puVar17;
            iVar58 = iVar58 + (CONCAT12(*puVar5,(ushort)*puVar1) & 0xffff);
            iVar59 = iVar59 + (uint)*puVar5;
            iVar60 = iVar60 + (uint)*puVar7;
            iVar61 = iVar61 + (uint)*puVar9;
            iVar53 = iVar53 + (CONCAT12(*puVar6,(ushort)*puVar2) & 0xffff);
            iVar55 = iVar55 + (uint)*puVar6;
            iVar56 = iVar56 + (uint)*puVar8;
            iVar57 = iVar57 + (uint)*puVar10;
          } while (lVar31 != 0);
          iVar53 = iVar53 + iVar58 + iVar62 + iVar66 + iVar55 + iVar59 + iVar63 + iVar67 +
                   iVar56 + iVar60 + iVar64 + iVar68 + iVar57 + iVar61 + iVar65 + iVar69;
          if (uVar4 == uVar33) goto LAB_010566a0;
        }
LAB_01056690:
        do {
          pbVar3 = src + uVar27;
          bVar26 = 199 < uVar27;
          uVar27 = uVar27 - 200;
          iVar53 = iVar53 + (uint)*pbVar3;
        } while (bVar26 && uVar27 != 0);
      }
LAB_010566a0:
      if (iVar53 != local_5c) {
        return 0x65;
      }
    }
  }
  if ((param_3 != (uint *)0x0) && (uVar27 = sqlite3BitvecSet(param_3,uVar20), (int)uVar27 != 0)) {
    return uVar27;
  }
  if ((uVar20 - 1 == 0) && (*(ushort *)(param_1 + 0xb2) != (ushort)src[0x14])) {
    *(ushort *)(param_1 + 0xb2) = (ushort)src[0x14];
  }
  if (*(long *)(param_1 + 0x120) == 0) {
    local_58 = sqlite3PagerLookup(param_1,uVar20);
    if (param_4 != 0) goto LAB_0105670c;
    if (local_58 == 0) goto LAB_01056714;
    bVar26 = (*(ushort *)(local_58 + 0x34) & 8) == 0;
  }
  else {
    local_58 = 0;
    if (param_4 != 0) {
LAB_0105670c:
      if (*(char *)(param_1 + 0xb) == '\0') {
        bVar26 = *param_2 <= *(long *)(param_1 + 0x68);
        goto LAB_01056740;
      }
    }
LAB_01056714:
    bVar26 = true;
  }
LAB_01056740:
  lVar31 = local_58;
  lVar36 = **(long **)(param_1 + 0x48);
  if (lVar36 != 0) {
    if (*(byte *)(param_1 + 0x15) < 4) {
      bVar26 = (bool)(*(byte *)(param_1 + 0x15) == 0 & bVar26);
    }
    if (bVar26) {
      uVar27 = (**(code **)(lVar36 + 0x18))
                         (*(long **)(param_1 + 0x48),src,*(long *)(param_1 + 0xc0),
                          *(long *)(param_1 + 0xc0) * (ulong)(uVar20 - 1));
      if (*(uint *)(param_1 + 0x28) < uVar20) {
        *(uint *)(param_1 + 0x28) = uVar20;
      }
      if (*(long *)(param_1 + 0x70) != 0) {
        uVar27 = uVar27 & 0xffffffff;
        backupUpdate(*(long *)(param_1 + 0x70),uVar20,src);
      }
      goto LAB_01056804;
    }
  }
  uVar27 = 0;
  if ((param_4 == 0) && (local_58 == 0)) {
    *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) | 2;
    uVar27 = (**(code **)(param_1 + 0x108))(param_1,uVar20,&local_58,1);
    *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) & 0xfd;
    if ((int)uVar27 != 0) {
      return uVar27;
    }
    sqlite3PcacheMakeDirty(local_58);
    uVar27 = 0;
    lVar31 = local_58;
  }
LAB_01056804:
  if (lVar31 != 0) {
    dest = *(____u8 *)(lVar31 + 8);
    uVar27 = uVar27 & 0xffffffff;
    memcpyFast(dest,src,*(usize *)(param_1 + 0xc0));
    (**(code **)(param_1 + 0x100))(local_58);
    if (uVar20 == 1) {
      uVar54 = *(undefined8 *)(dest + 0x18);
      *(undefined8 *)(param_1 + 0x90) = *(undefined8 *)(dest + 0x20);
      *(undefined8 *)(param_1 + 0x88) = uVar54;
    }
    sqlite3PcacheRelease(local_58);
  }
  return uVar27;
}

