
/* WARNING: Removing unreachable block (ram,0x01076734) */

int balance(char *param_1)

{
  char **ppcVar1;
  ____u8 puVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  undefined1 *puVar6;
  ____const_u8 src;
  uint *src_00;
  char cVar7;
  byte bVar8;
  undefined1 uVar9;
  byte bVar10;
  byte bVar11;
  char cVar12;
  ushort uVar13;
  ushort uVar14;
  undefined2 uVar15;
  int iVar16;
  undefined4 uVar17;
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  ulong uVar32;
  ulong uVar33;
  undefined1 auVar34 [16];
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  undefined1 auVar37 [16];
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  uint uVar40;
  ulong uVar41;
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  uint6 uVar46;
  bool bVar47;
  byte *pbVar59;
  byte *pbVar58;
  byte *pbVar57;
  byte *pbVar56;
  byte *pbVar55;
  byte *pbVar54;
  byte *pbVar53;
  byte *pbVar52;
  byte *pbVar51;
  byte *pbVar50;
  byte *pbVar49;
  byte *pbVar48;
  char **ppcVar79;
  char **ppcVar78;
  char **ppcVar77;
  char *pcVar76;
  char *pcVar75;
  char *pcVar74;
  char *pcVar73;
  char *pcVar72;
  char *pcVar71;
  char *pcVar70;
  char *pcVar69;
  char *pcVar68;
  char *pcVar67;
  char *pcVar66;
  char *pcVar65;
  char *pcVar64;
  char *pcVar63;
  char *pcVar62;
  char *pcVar61;
  char *pcVar60;
  ushort uVar80;
  int iVar81;
  uint uVar82;
  uint uVar83;
  uint uVar84;
  int iVar85;
  uint uVar86;
  int iVar87;
  long lVar88;
  undefined8 *puVar89;
  char **ppcVar90;
  uint uVar91;
  uint uVar92;
  char *pcVar93;
  long lVar94;
  ulong uVar95;
  undefined1 *puVar96;
  char ***pppcVar97;
  short sVar98;
  uint uVar99;
  int iVar100;
  code *pcVar101;
  ulong uVar102;
  int *piVar103;
  ulong uVar104;
  long lVar105;
  ulong uVar106;
  ulong uVar107;
  char **ppcVar108;
  char **ppcVar109;
  int iVar110;
  long lVar111;
  ulong uVar112;
  long *plVar113;
  char *pcVar114;
  usize len;
  char *pcVar115;
  char **ppcVar116;
  ulong uVar117;
  long lVar118;
  ushort *puVar119;
  uint *puVar120;
  long lVar121;
  ulong uVar122;
  undefined8 *puVar123;
  ulong uVar124;
  int iVar125;
  char *pcVar126;
  undefined1 auVar127 [16];
  undefined1 auVar128 [16];
  byte bVar129;
  byte bVar130;
  byte bVar131;
  byte bVar132;
  byte bVar133;
  byte bVar134;
  byte bVar135;
  byte bVar136;
  byte bVar137;
  byte bVar142;
  ulong uVar138;
  byte bVar141;
  undefined1 auVar139 [16];
  undefined1 auVar140 [16];
  ulong uVar143;
  ulong uVar144;
  byte bVar148;
  undefined1 auVar145 [16];
  undefined1 auVar146 [16];
  undefined1 auVar147 [16];
  byte bVar152;
  byte bVar153;
  undefined1 auVar149 [16];
  undefined1 auVar150 [16];
  undefined1 auVar151 [16];
  ulong uVar154;
  ulong uVar155;
  byte bVar157;
  undefined1 auVar156 [16];
  undefined1 auVar158 [16];
  undefined1 auVar159 [16];
  undefined1 auVar160 [16];
  undefined1 auVar161 [16];
  undefined1 auVar162 [16];
  ulong local_298;
  uint local_1ec;
  undefined1 auStack_1dd [4];
  char local_1d9 [9];
  char *local_1d0;
  char *pcStack_1c8;
  char **local_1c0;
  char **local_1b8;
  char **local_1b0 [5];
  undefined8 uStack_188;
  uint uStack_184;
  undefined8 local_180;
  undefined8 uStack_178;
  undefined8 local_170;
  undefined2 local_15a [5];
  uint local_150 [5];
  uint local_13c [5];
  undefined4 local_128;
  undefined1 local_124;
  uint local_120;
  undefined8 local_11c;
  uint auStack_10c [5];
  uint local_f8 [4];
  long alStack_e8 [3];
  undefined8 local_d0;
  char *pcStack_c8;
  uint local_c0;
  ushort local_bc;
  ushort local_ba;
  char *local_a8;
  long local_a0;
  long local_98;
  undefined4 local_90;
  int iStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  uint local_78;
  ushort local_74;
  ushort local_72;
  
  iVar87 = *(int *)(*(long *)(param_1 + 0x20) + 0x38);
  puVar123 = (undefined8 *)0x0;
  pcVar114 = *(char **)(param_1 + 0x88);
LAB_01076240:
  if ((*(int *)(pcVar114 + 0x14) < 0) && (iVar81 = btreeComputeFreeSpace(pcVar114), iVar81 != 0)) {
LAB_01078758:
    uVar82 = 0;
    goto LAB_01078798;
  }
  if (pcVar114[0xc] == '\0') {
    if ((*(int *)(pcVar114 + 0x14) <= (int)((uint)(iVar87 << 1) / 3)) ||
       (cVar7 = param_1[0x54], cVar7 == '\0')) goto LAB_01078758;
  }
  else {
    cVar7 = param_1[0x54];
    if (cVar7 == '\0') {
      for (pcVar93 = *(char **)(*(long *)(param_1 + 0x20) + 0x10); pcVar93 != (char *)0x0;
          pcVar93 = *(char **)(pcVar93 + 0x28)) {
        if (((pcVar93 != param_1) && (*pcVar93 == '\0')) &&
           (*(long *)(pcVar93 + 0x88) == *(long *)(param_1 + 0x88))) {
          uVar82 = 0xb;
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1217b,&DAT_01004379);
          goto LAB_01078798;
        }
      }
      lVar88 = *(long *)(pcVar114 + 0x70);
      lVar121 = *(long *)(pcVar114 + 0x48);
      local_1d0 = (char *)0x0;
      local_88 = 0;
      lVar94 = *(long *)(lVar88 + 0x28);
      if (((*(ushort *)(lVar88 + 0x34) >> 2 & 1) == 0) ||
         (*(uint *)(lVar94 + 0x20) < *(uint *)(lVar88 + 0x30))) {
        uVar82 = *(int *)(lVar94 + 0x30);
        if (uVar82 == 0) {
          if (*(uint *)(lVar94 + 0xc0) < *(uint *)(lVar94 + 0xb8)) {
            uVar82 = pagerWriteLargeSector();
          }
          else {
            uVar82 = pager_write();
          }
          goto joined_r0x0107660c;
        }
LAB_01078794:
        param_1[0x98] = '\0';
        param_1[0x99] = '\0';
        param_1[0x9a] = '\0';
        param_1[0x9b] = '\0';
        param_1[0x9c] = '\0';
        param_1[0x9d] = '\0';
        param_1[0x9e] = '\0';
        param_1[0x9f] = '\0';
        goto LAB_01078798;
      }
      if (*(int *)(lVar94 + 0x80) != 0) {
        uVar82 = subjournalPageIfRequired();
joined_r0x0107660c:
        if (uVar82 != 0) goto LAB_01078794;
      }
      local_d0._0_4_ =
           allocateBtreePage(lVar121,&local_1d0,&local_88,*(undefined4 *)(pcVar114 + 4),0);
      pcVar93 = local_1d0;
      if ((int)local_d0 == 0) {
        lVar94 = *(long *)(pcVar114 + 0x48);
        lVar111 = *(long *)(local_1d0 + 0x50);
        src = (____const_u8)(*(long *)(pcVar114 + 0x50) + (ulong)(byte)pcVar114[9]);
        uVar80 = *(ushort *)(src + 5);
        uVar82 = (uint)(uVar80 >> 8) | (uVar80 & 0xff00ff) << 8;
        lVar88 = 100;
        if (*(int *)(local_1d0 + 4) != 1) {
          lVar88 = 0;
        }
        memcpyFast((____u8)(lVar111 + (ulong)uVar82),
                   (____const_u8)(*(long *)(pcVar114 + 0x50) + (ulong)uVar82),
                   (ulong)(*(int *)(lVar94 + 0x38) - uVar82));
        memcpyFast((____u8)(lVar111 + lVar88),src,
                   (ulong)*(ushort *)(pcVar114 + 0x12) + (ulong)*(ushort *)(pcVar114 + 0x18) * 2);
        *pcVar93 = '\0';
        uVar82 = btreeInitPage(pcVar93);
        if ((uVar82 == 0) && (uVar82 = btreeComputeFreeSpace(pcVar93), uVar82 == 0)) {
          if (*(char *)(lVar94 + 0x21) == '\0') {
            cVar7 = *(char *)(lVar121 + 0x21);
            uVar82 = 0;
            goto joined_r0x010767c0;
          }
          uVar82 = setChildPtrmaps(pcVar93);
        }
        cVar7 = *(char *)(lVar121 + 0x21);
        local_d0._0_4_ = uVar82;
      }
      else {
        cVar7 = *(char *)(lVar121 + 0x21);
        uVar82 = (int)local_d0;
      }
joined_r0x010767c0:
      if (cVar7 != '\0') {
        ptrmapPut(lVar121,local_88,5,*(undefined4 *)(pcVar114 + 4),&local_d0);
        uVar82 = (int)local_d0;
      }
      if (uVar82 != 0) {
        param_1[0x98] = '\0';
        param_1[0x99] = '\0';
        param_1[0x9a] = '\0';
        param_1[0x9b] = '\0';
        param_1[0x9c] = '\0';
        param_1[0x9d] = '\0';
        param_1[0x9e] = '\0';
        param_1[0x9f] = '\0';
        if (pcVar93 != (char *)0x0) {
          lVar88 = *(long *)(pcVar93 + 0x70);
          if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease();
          }
          else {
            lVar94 = *(long *)(lVar88 + 0x28);
            *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
            *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
            *(long *)(lVar94 + 0xa8) = lVar88;
            (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                      (*(long **)(lVar94 + 0x48),
                       *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                       *(undefined8 *)(lVar88 + 8));
          }
        }
        goto LAB_01078798;
      }
      memcpyFast((____u8)(pcVar93 + 0x1c),(____const_u8)(pcVar114 + 0x1c),
                 (ulong)(byte)pcVar114[0xc] << 1);
      memcpyFast((____u8)(pcVar93 + 0x28),(____const_u8)(pcVar114 + 0x28),
                 (ulong)(byte)pcVar114[0xc] << 3);
      pcVar93[0xc] = pcVar114[0xc];
      zeroPage(pcVar114,**(byte **)(pcVar93 + 0x50) & 0xf7);
      auVar127[8] = 0xf8;
      auVar127._0_8_ = 0xfffffff0ffffffe8;
      auVar145._4_4_ = local_88;
      auVar145._0_4_ = local_88;
      auVar145._8_4_ = local_88;
      auVar145._12_4_ = local_88;
      auVar127[9] = 0xff;
      auVar127[10] = 0xff;
      auVar127[0xb] = 0xff;
      auVar127._12_4_ = 0;
      auVar127 = NEON_ushl(auVar145,auVar127,4);
      *(uint *)(*(long *)(pcVar114 + 0x50) + (ulong)(byte)pcVar114[9] + 8) =
           CONCAT13(auVar127[0xc],CONCAT12(auVar127[8],CONCAT11(auVar127[4],auVar127[0])));
      param_1[0x54] = '\x01';
      param_1[0x56] = '\0';
      param_1[0x57] = '\0';
      param_1[0x58] = '\0';
      param_1[0x59] = '\0';
      *(char **)(param_1 + 0x90) = pcVar114;
      *(char **)(param_1 + 0x98) = pcVar93;
      *(char **)(param_1 + 0x88) = pcVar93;
      pcVar114 = pcVar93;
      goto LAB_01076240;
    }
  }
  lVar121 = *(long *)(param_1 + ((long)cVar7 + -1) * 8 + 0x90);
  lVar88 = *(long *)(lVar121 + 0x70);
  uVar91 = (uint)*(ushort *)(param_1 + ((long)cVar7 + -1) * 2 + 0x58);
  lVar94 = *(long *)(lVar88 + 0x28);
  puVar89 = puVar123;
  if (((*(ushort *)(lVar88 + 0x34) >> 2 & 1) != 0) &&
     (*(uint *)(lVar88 + 0x30) <= *(uint *)(lVar94 + 0x20))) {
    if (*(int *)(lVar94 + 0x80) != 0) {
      uVar82 = subjournalPageIfRequired();
joined_r0x010763e0:
      if (uVar82 != 0) goto LAB_01076348;
    }
LAB_010763e4:
    if ((*(int *)(lVar121 + 0x14) < 0) && (uVar82 = btreeComputeFreeSpace(lVar121), uVar82 != 0))
    goto LAB_01076348;
    if ((pcVar114[2] != '\0') &&
       ((((pcVar114[0xc] == '\x01' && (*(short *)(pcVar114 + 0x1c) == *(short *)(pcVar114 + 0x18)))
         && (*(int *)(lVar121 + 4) != 1)) && (*(ushort *)(lVar121 + 0x18) == uVar91)))) {
      if (*(short *)(pcVar114 + 0x1c) == 0) {
        uVar82 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11d3a,&DAT_01004379);
      }
      else {
        lVar88 = *(long *)(pcVar114 + 0x48);
        uVar82 = allocateBtreePage(lVar88,&local_88,auStack_10c + 1,0,0);
        if (uVar82 == 0) {
          local_a8 = *(char **)(pcVar114 + 0x28);
          local_11c._0_2_ = (**(code **)(pcVar114 + 0x78))(pcVar114);
          puVar96 = (undefined1 *)CONCAT44(uStack_84,local_88);
          lVar94 = *(long *)(puVar96 + 0x48);
          lVar111 = *(long *)(puVar96 + 0x50);
          bVar8 = puVar96[9];
          if ((*(ushort *)(lVar94 + 0x28) & 0xc) != 0) {
            fastMemset((____u8)(lVar111 + (ulong)bVar8),0,
                       (ulong)(*(int *)(lVar94 + 0x38) - (uint)bVar8));
          }
          puVar6 = (undefined1 *)(lVar111 + (ulong)bVar8);
          *puVar6 = 0xd;
          *(undefined4 *)(puVar6 + 1) = 0;
          puVar6[7] = 0;
          local_1d0 = (char *)CONCAT44(local_1d0._4_4_,1);
          puVar6[5] = (char)((uint)*(undefined4 *)(lVar94 + 0x38) >> 8);
          puVar6[6] = (char)*(undefined4 *)(lVar94 + 0x38);
          uVar82 = bVar8 + 8;
          uVar91 = *(uint *)(lVar94 + 0x38);
          *(code **)(puVar96 + 0x78) = cellSizePtr;
          *(undefined2 *)(puVar96 + 1) = 0x101;
          lVar105 = *(long *)(puVar96 + 0x48);
          puVar96[8] = 1;
          puVar96[10] = 0;
          *(code **)(puVar96 + 0x80) = btreeParseCellPtr;
          *(uint *)(puVar96 + 0x14) = uVar91 - uVar82 & 0xffff;
          *(undefined2 *)(puVar96 + 0xe) = *(undefined2 *)(lVar105 + 0x2e);
          *(undefined2 *)(puVar96 + 0x10) = *(undefined2 *)(lVar105 + 0x30);
          uVar9 = *(undefined1 *)(lVar105 + 0x25);
          *(short *)(puVar96 + 0x12) = (short)uVar82;
          *(ulong *)(puVar96 + 0x58) = lVar111 + (ulong)uVar91;
          *(ulong *)(puVar96 + 0x60) = lVar111 + (ulong)uVar82;
          local_1b8 = (char **)&local_11c;
          *(long *)(puVar96 + 0x68) = lVar111;
          puVar96[0xc] = 0;
          puVar96[0xb] = uVar9;
          sVar98 = *(short *)(lVar94 + 0x34);
          *(undefined2 *)(puVar96 + 0x18) = 0;
          *puVar96 = 1;
          *(short *)(puVar96 + 0x1a) = sVar98 + -1;
          local_1b0[0] = *(char ***)(pcVar114 + 0x58);
          local_180 = CONCAT44(local_180._4_4_,2);
          pcStack_1c8 = pcVar114;
          local_1c0 = &local_a8;
          uVar82 = rebuildPage(&local_1d0,0,1,puVar96);
          local_f8[1] = uVar82;
          if (uVar82 == 0) {
            *(uint *)(puVar96 + 0x14) =
                 (*(int *)(lVar88 + 0x38) -
                 ((uint)*(ushort *)(puVar96 + 0x12) + (uint)(ushort)local_11c)) + -2;
            if (*(char *)(lVar88 + 0x21) != '\0') {
              ptrmapPut(lVar88,auStack_10c[1],5,*(undefined4 *)(lVar121 + 4),auStack_10c + 6);
              pcVar93 = local_a8;
              if ((*(ushort *)(puVar96 + 0x10) < (ushort)local_11c) && (local_f8[1] == 0)) {
                (**(code **)(puVar96 + 0x80))(puVar96,local_a8,&local_d0);
                if (local_bc < local_c0) {
                  if ((*(char **)(puVar96 + 0x58) < pcVar93) ||
                     (pcVar93 + local_bc <= *(char **)(puVar96 + 0x58))) {
                    uVar82 = (*(uint *)(pcVar93 + ((ulong)local_ba - 4)) & 0xff00ff00) >> 8 |
                             (*(uint *)(pcVar93 + ((ulong)local_ba - 4)) & 0xff00ff) << 8;
                    ptrmapPut(*(undefined8 *)(puVar96 + 0x48),uVar82 >> 0x10 | uVar82 << 0x10,3,
                              *(undefined4 *)(puVar96 + 4),auStack_10c + 6);
                  }
                  else {
                    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x105a9,
                                &DAT_01004379);
                    local_f8[1] = 0xb;
                  }
                }
              }
            }
            uVar104 = 0;
            lVar88 = *(long *)(pcVar114 + 0x60) + (ulong)*(ushort *)(pcVar114 + 0x18) * 2;
            pcVar93 = (char *)(*(long *)(pcVar114 + 0x50) +
                              (ulong)(CONCAT11(*(undefined1 *)(lVar88 + -2),
                                               *(undefined1 *)(lVar88 + -1)) &
                                     *(ushort *)(pcVar114 + 0x1a)));
            do {
              pcVar115 = pcVar93;
              pcVar93 = pcVar115 + 1;
              if (-1 < *pcVar115) break;
              bVar47 = uVar104 < 8;
              uVar104 = uVar104 + 1;
            } while (bVar47);
            lVar88 = 0;
            do {
              pcVar126 = pcVar93 + lVar88;
              lVar94 = lVar88 + 1;
              cVar7 = *pcVar126;
              local_a8 = pcVar126 + 1;
              local_1d9[lVar88] = cVar7;
              if (-1 < cVar7) break;
              lVar88 = lVar94;
            } while (pcVar126 + 1 < pcVar115 + 10);
            if (local_f8[1] == 0) {
              insertCell(lVar121,*(undefined2 *)(lVar121 + 0x18),auStack_1dd,(int)lVar94 + 4,0,
                         *(undefined4 *)(pcVar114 + 4),auStack_10c + 6);
            }
            auVar149[8] = 0xf8;
            auVar149._0_8_ = 0xfffffff0ffffffe8;
            auVar156._4_4_ = auStack_10c[1];
            auVar156._0_4_ = auStack_10c[1];
            auVar156._8_4_ = auStack_10c[1];
            auVar156._12_4_ = auStack_10c[1];
            auVar149[9] = 0xff;
            auVar149[10] = 0xff;
            auVar149[0xb] = 0xff;
            auVar149._12_4_ = 0;
            auVar127 = NEON_ushl(auVar156,auVar149,4);
            *(uint *)(*(long *)(lVar121 + 0x50) + (ulong)*(byte *)(lVar121 + 9) + 8) =
                 CONCAT13(auVar127[0xc],CONCAT12(auVar127[8],CONCAT11(auVar127[4],auVar127[0])));
            lVar88 = *(long *)(puVar96 + 0x70);
            if ((*(byte *)(lVar88 + 0x34) >> 5 & 1) == 0) {
              sqlite3PcacheRelease();
            }
            else {
              lVar94 = *(long *)(lVar88 + 0x28);
              *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
              *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
              *(long *)(lVar94 + 0xa8) = lVar88;
              (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                        (*(long **)(lVar94 + 0x48),
                         *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                         *(undefined8 *)(lVar88 + 8));
            }
            uVar82 = local_f8[1];
            goto LAB_01076348;
          }
          lVar88 = *(long *)(puVar96 + 0x70);
          if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease();
          }
          else {
            lVar94 = *(long *)(lVar88 + 0x28);
            *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
            *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
            *(long *)(lVar94 + 0xa8) = lVar88;
            (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                      (*(long **)(lVar94 + 0x48),
                       *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                       *(undefined8 *)(lVar88 + 8));
          }
        }
      }
      goto LAB_01076348;
    }
    puVar89 = (undefined8 *)pcache1Alloc(*(undefined4 *)(*(long *)(param_1 + 0x20) + 0x34));
    bVar8 = param_1[3];
    local_128 = 0;
    local_124 = 0;
    local_170 = 0;
    pcStack_1c8 = (char *)0x0;
    local_1d0 = (char *)0x0;
    local_1b8 = (char **)0x0;
    local_1c0 = (char **)0x0;
    local_1b0[1] = (char **)0x0;
    local_1b0[0] = (char **)0x0;
    local_1b0[3] = (char **)0x0;
    local_1b0[2] = (char **)0x0;
    uStack_188 = 0;
    local_1b0[4] = (char **)0x0;
    uStack_178 = 0;
    local_180 = 0;
    if (puVar89 != (undefined8 *)0x0) {
      uVar5 = (uint)*(ushort *)(lVar121 + 0x18) + (uint)*(byte *)(lVar121 + 0xc);
      if (uVar5 < 2) {
        iVar81 = 0;
      }
      else {
        if (uVar91 == 0) {
          iVar81 = 0;
        }
        else if (uVar5 == uVar91) {
          iVar81 = uVar91 + (bVar8 & 1) + -2;
        }
        else {
          iVar81 = uVar91 - 1;
        }
        uVar5 = 2 - (bVar8 & 1);
      }
      uVar104 = (ulong)uVar5;
      uVar82 = (iVar81 - (uint)*(byte *)(lVar121 + 0xc)) + uVar5;
      if (uVar82 == *(ushort *)(lVar121 + 0x18)) {
        puVar120 = (uint *)(*(long *)(lVar121 + 0x50) + (ulong)*(byte *)(lVar121 + 9) + 8);
      }
      else {
        puVar96 = (undefined1 *)(*(long *)(lVar121 + 0x60) + (long)(int)uVar82 * 2);
        puVar120 = (uint *)(*(long *)(lVar121 + 0x50) +
                           (ulong)(CONCAT11(*puVar96,puVar96[1]) & *(ushort *)(lVar121 + 0x1a)));
      }
      lVar88 = *(long *)(lVar121 + 0x48);
      len = uVar104 << 3;
      iVar110 = 0;
      uVar3 = uVar5 + 1;
      uVar82 = (*puVar120 & 0xff00ff00) >> 8 | (*puVar120 & 0xff00ff) << 8;
      local_1ec = uVar82 >> 0x10 | uVar82 << 0x10;
      uVar122 = uVar104;
      do {
        uVar82 = getAndInitPage(lVar88,local_1ec,(long)&local_a8 + len,0,0);
        iStack_8c = uVar82;
        if (uVar82 != 0) break;
        pcVar93 = (&local_a8)[uVar122];
        if (*(int *)(pcVar93 + 0x14) < 0) {
          uVar82 = btreeComputeFreeSpace(pcVar93);
          iStack_8c = uVar82;
          if (uVar82 != 0) goto LAB_01076a4c;
        }
        iVar125 = iVar110 + (uint)*(ushort *)(pcVar93 + 0x18);
        iVar110 = iVar125 + 4;
        if (uVar122 == 0) {
          uVar82 = iVar125 + 7;
          uVar83 = uVar82 & 0x7ffffffc;
          local_120 = local_1ec;
          ppcVar90 = (char **)sqlite3Malloc((long)(int)(*(int *)(lVar88 + 0x34) + uVar83 * 10));
          pcVar93 = local_a8;
          local_1c0 = ppcVar90;
          if (ppcVar90 != (char **)0x0) {
            ppcVar1 = ppcVar90 + uVar83;
            uVar106 = (ulong)(uVar82 >> 2) & 0x1fffffff;
            uVar122 = 0;
            bVar10 = local_a8[8];
            iVar110 = 0;
            uVar124 = 0;
            pcStack_1c8 = local_a8;
            bVar11 = local_a8[2];
            local_1b8 = ppcVar1;
            goto LAB_01076bf0;
          }
          uVar91 = 0;
          uVar82 = 7;
          goto LAB_01076ab0;
        }
        uVar124 = uVar122 - 1;
        if (*(byte *)(lVar121 + 0xc) == 0) {
          iVar125 = iVar81 + -1 + (int)uVar122;
LAB_01076984:
          puVar96 = (undefined1 *)
                    (*(long *)(lVar121 + 0x60) +
                    (long)(int)(iVar125 - (uint)*(byte *)(lVar121 + 0xc)) * 2);
          src_00 = (uint *)(*(long *)(lVar121 + 0x50) +
                           (ulong)(CONCAT11(*puVar96,puVar96[1]) & *(ushort *)(lVar121 + 0x1a)));
          pcVar101 = *(code **)(lVar121 + 0x78);
          uVar83 = *src_00;
          alStack_e8[uVar122] = (long)src_00;
          uVar82 = (*pcVar101)(lVar121,src_00);
          uVar82 = uVar82 & 0xffff;
          auStack_10c[uVar122 - 5] = uVar82;
          if (((*(byte *)(lVar88 + 0x28) & 0xc) != 0) &&
             (iVar16 = (int)src_00 - *(int *)(lVar121 + 0x50),
             (int)(iVar16 + uVar82) <= *(int *)(lVar88 + 0x38))) {
            memcpyFast((____u8)((long)puVar89 + (long)iVar16),(____const_u8)src_00,(ulong)uVar82);
            alStack_e8[uVar122] = (long)puVar89 + ((long)src_00 - *(long *)(lVar121 + 0x50));
          }
          uVar83 = (uVar83 & 0xff00ff00) >> 8 | (uVar83 & 0xff00ff) << 8;
          local_1ec = uVar83 >> 0x10 | uVar83 << 0x10;
          dropCell(lVar121,iVar125 - (uint)*(byte *)(lVar121 + 0xc),(ulong)uVar82,&iStack_8c);
          uVar82 = iStack_8c;
        }
        else {
          if (iVar81 + -1 + (int)uVar122 != (uint)*(ushort *)(lVar121 + 0x1c)) {
            iVar125 = iVar81 + (int)uVar124;
            goto LAB_01076984;
          }
          pcVar101 = *(code **)(lVar121 + 0x78);
          uVar82 = **(uint **)(lVar121 + 0x28);
          alStack_e8[uVar122] = (long)*(uint **)(lVar121 + 0x28);
          uVar82 = (uVar82 & 0xff00ff00) >> 8 | (uVar82 & 0xff00ff) << 8;
          local_1ec = uVar82 >> 0x10 | uVar82 << 0x10;
          uVar82 = (*pcVar101)(lVar121);
          auStack_10c[uVar122 - 5] = uVar82 & 0xffff;
          *(undefined1 *)(lVar121 + 0xc) = 0;
          uVar82 = 0;
        }
        len = len - 8;
        uVar122 = uVar124;
      } while (uVar82 == 0);
      len = (long)((uVar122 << 0x20) + 0x100000000) >> 0x1d;
LAB_01076a4c:
      fastMemset((____u8)&local_a8,0,len);
      uVar122 = 0;
      goto LAB_01076a5c;
    }
    uVar82 = 7;
    goto joined_r0x01077974;
  }
  uVar82 = *(int *)(lVar94 + 0x30);
  if (*(int *)(lVar94 + 0x30) == 0) {
    if (*(uint *)(lVar94 + 0xb8) <= *(uint *)(lVar94 + 0xc0)) {
      uVar82 = pager_write();
      goto joined_r0x010763e0;
    }
    uVar82 = pagerWriteLargeSector();
    if (uVar82 == 0) goto LAB_010763e4;
  }
  goto LAB_01076348;
LAB_01076bf0:
  do {
    pcVar126 = (&local_a8)[uVar122];
    pcVar115 = *(char **)(pcVar126 + 0x50);
    if (*pcVar115 != **(char **)(pcVar93 + 0x50)) {
      uVar82 = 0xb;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11ee1,&DAT_01004379);
      uVar122 = 0;
      goto LAB_01076a5c;
    }
    uVar80 = *(ushort *)(pcVar126 + 0x18);
    uVar112 = (ulong)*(ushort *)(pcVar126 + 0x12);
    uVar13 = *(ushort *)(pcVar126 + 0x1a);
    ppcVar108 = (char **)(pcVar115 + uVar112);
    fastMemset((____u8)((long)ppcVar1 + (long)(int)uVar124 * 2),0,
               ((ulong)(byte)pcVar126[0xc] + (ulong)uVar80) * 2);
    bVar131 = pcVar126[0xc];
    uVar95 = (ulong)bVar131;
    bVar129 = (byte)uVar13;
    bVar130 = (byte)(uVar13 >> 8);
    if (bVar131 != 0) {
      uVar14 = *(ushort *)(pcVar126 + 0x1c);
      uVar102 = (ulong)uVar14;
      if (uVar80 < uVar14) {
        uVar82 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11ef9,&DAT_01004379);
        uVar122 = 0;
        goto LAB_01077a9c;
      }
      uVar117 = (ulong)(int)uVar124;
      if (uVar14 != 0) {
        uVar82 = (uint)uVar14;
        if (uVar82 < 0x10) {
LAB_01076c94:
          uVar124 = 0;
LAB_01076c98:
          iVar125 = uVar82 - (int)uVar124;
          do {
            cVar12 = *(char *)ppcVar108;
            pcVar61 = (char *)((long)ppcVar108 + 1);
            iVar125 = iVar125 + -1;
            ppcVar108 = (char **)((long)ppcVar108 + 2);
            ppcVar90[uVar117] = pcVar115 + (CONCAT11(cVar12,*pcVar61) & uVar13);
            uVar117 = uVar117 + 1;
          } while (iVar125 != 0);
        }
        else {
          ppcVar116 = ppcVar90 + uVar117;
          if ((ppcVar116 < pcVar115 + uVar112 + (ulong)(uVar82 - 1) * 2 + 2) &&
             (ppcVar108 < ppcVar90 + uVar117 + (uVar82 - 1) + 1)) goto LAB_01076c94;
          uVar124 = uVar102 & 0xfff0;
          uVar107 = uVar102 & 0xfff0;
          ppcVar108 = (char **)((long)ppcVar108 + uVar124 * 2);
          uVar117 = uVar124 + uVar117;
          do {
            pbVar59 = (byte *)(pcVar115 + uVar112);
            uVar107 = uVar107 - 0x10;
            uVar112 = uVar112 + 0x20;
            bVar132 = pbVar59[2];
            bVar135 = pbVar59[3];
            bVar133 = pbVar59[10];
            bVar137 = pbVar59[0xb];
            bVar134 = pbVar59[0x12];
            bVar141 = pbVar59[0x13];
            bVar136 = pbVar59[0x1b];
            uVar46 = (uint6)CONCAT14(pbVar59[0x1a],
                                     (uint)CONCAT12(pbVar59[0x1a],(ushort)pbVar59[0x18])) &
                     0xffff0000ffff;
            auVar146._6_2_ = 0;
            auVar146._0_6_ = uVar46;
            auVar146[8] = pbVar59[0x1c];
            auVar146._9_3_ = 0;
            auVar146[0xc] = pbVar59[0x1e];
            auVar146._13_3_ = 0;
            uVar84 = (uint)CONCAT12(bVar134,(ushort)pbVar59[0x10]);
            auVar150._1_3_ = 0;
            auVar150[0] = pbVar59[0x19];
            auVar150[4] = bVar136;
            auVar150._5_3_ = 0;
            auVar150[8] = pbVar59[0x1d];
            auVar150._9_3_ = 0;
            auVar150[0xc] = pbVar59[0x1f];
            auVar150._13_3_ = 0;
            uVar40 = (uint)CONCAT12(bVar133,(ushort)pbVar59[8]);
            auVar139._6_2_ = 0;
            auVar139._0_6_ =
                 (uint6)CONCAT14(bVar141,(uint)CONCAT12(bVar141,(ushort)pbVar59[0x11])) &
                 0xffff0000ffff;
            auVar139[8] = pbVar59[0x15];
            auVar139._9_3_ = 0;
            auVar139[0xc] = pbVar59[0x17];
            auVar139._13_3_ = 0;
            uVar92 = (uint)CONCAT12(bVar132,(ushort)*pbVar59);
            uVar99 = (uint)CONCAT12(bVar137,(ushort)pbVar59[9]);
            uVar86 = (uint)CONCAT12(bVar135,(ushort)pbVar59[1]);
            auVar127 = NEON_ext(auVar146,auVar146,8,1);
            auVar159._5_3_ = 0;
            auVar159._0_5_ = CONCAT14(bVar134,uVar84) & 0xff0000ffff;
            auVar159[8] = pbVar59[0x14];
            auVar159._9_3_ = 0;
            auVar159[0xc] = pbVar59[0x16];
            auVar159._13_3_ = 0;
            auVar31._5_3_ = 0;
            auVar31._0_5_ = CONCAT14(bVar134,uVar84) & 0xff0000ffff;
            auVar31[8] = pbVar59[0x14];
            auVar31._9_3_ = 0;
            auVar31[0xc] = pbVar59[0x16];
            auVar31._13_3_ = 0;
            auVar145 = NEON_ext(auVar159,auVar31,8,1);
            auVar159 = NEON_ext(auVar150,auVar150,8,1);
            auVar161._5_3_ = 0;
            auVar161._0_5_ = CONCAT14(bVar133,uVar40) & 0xff0000ffff;
            auVar161[8] = pbVar59[0xc];
            auVar161._9_3_ = 0;
            auVar161[0xc] = pbVar59[0xe];
            auVar161._13_3_ = 0;
            auVar162._5_3_ = 0;
            auVar162._0_5_ = CONCAT14(bVar133,uVar40) & 0xff0000ffff;
            auVar162[8] = pbVar59[0xc];
            auVar162._9_3_ = 0;
            auVar162[0xc] = pbVar59[0xe];
            auVar162._13_3_ = 0;
            auVar156 = NEON_ext(auVar161,auVar162,8,1);
            auVar161 = NEON_ext(auVar139,auVar139,8,1);
            auVar38._5_3_ = 0;
            auVar38._0_5_ = CONCAT14(bVar132,uVar92) & 0xff0000ffff;
            auVar38[8] = pbVar59[4];
            auVar38._9_3_ = 0;
            auVar38[0xc] = pbVar59[6];
            auVar38._13_3_ = 0;
            auVar39._5_3_ = 0;
            auVar39._0_5_ = CONCAT14(bVar132,uVar92) & 0xff0000ffff;
            auVar39[8] = pbVar59[4];
            auVar39._9_3_ = 0;
            auVar39[0xc] = pbVar59[6];
            auVar39._13_3_ = 0;
            auVar162 = NEON_ext(auVar38,auVar39,8,1);
            bVar148 = (byte)(uVar46 >> 0x20);
            auVar44._5_3_ = 0;
            auVar44._0_5_ = CONCAT14(bVar137,uVar99) & 0xff0000ffff;
            auVar44[8] = pbVar59[0xd];
            auVar44._9_3_ = 0;
            auVar44[0xc] = pbVar59[0xf];
            auVar44._13_3_ = 0;
            auVar45._5_3_ = 0;
            auVar45._0_5_ = CONCAT14(bVar137,uVar99) & 0xff0000ffff;
            auVar45[8] = pbVar59[0xd];
            auVar45._9_3_ = 0;
            auVar45[0xc] = pbVar59[0xf];
            auVar45._13_3_ = 0;
            auVar149 = NEON_ext(auVar44,auVar45,8,1);
            auVar158._5_3_ = 0;
            auVar158._0_5_ = CONCAT14(bVar135,uVar86) & 0xff0000ffff;
            auVar158[8] = pbVar59[5];
            auVar158._9_3_ = 0;
            auVar158[0xc] = pbVar59[7];
            auVar158._13_3_ = 0;
            auVar160._5_3_ = 0;
            auVar160._0_5_ = CONCAT14(bVar135,uVar86) & 0xff0000ffff;
            auVar160[8] = pbVar59[5];
            auVar160._9_3_ = 0;
            auVar160[0xc] = pbVar59[7];
            auVar160._13_3_ = 0;
            auVar158 = NEON_ext(auVar158,auVar160,8,1);
            bVar157 = auVar127[4] | auVar159[5];
            uVar143 = (ulong)CONCAT15(bVar148,CONCAT14(bVar136,(uint)CONCAT11(pbVar59[0x18],
                                                                              pbVar59[0x19]))) &
                      0xffffffff;
            bVar152 = auVar145[4] | auVar161[5];
            uVar33 = (ulong)CONCAT15(bVar134,CONCAT14(bVar141,(uint)CONCAT11(pbVar59[0x10],
                                                                             pbVar59[0x11]))) &
                     0xffffffff;
            bVar142 = auVar156[4] | auVar149[5];
            uVar41 = (ulong)CONCAT15(bVar133,CONCAT14(bVar137,(uint)CONCAT11(pbVar59[8],pbVar59[9]))
                                    ) & 0xffffffff;
            uVar155 = (ulong)CONCAT15(bVar157,CONCAT14(auVar159[4],
                                                       (uint)CONCAT11(auVar127[0] | auVar159[1],
                                                                      auVar159[0]))) & 0xffffffff;
            uVar144 = (ulong)CONCAT15(bVar152,CONCAT14(auVar161[4],
                                                       (uint)CONCAT11(auVar145[0] | auVar161[1],
                                                                      auVar161[0]))) & 0xffffffff;
            bVar153 = auVar162[4] | auVar158[5];
            uVar32 = (ulong)CONCAT15(bVar132,CONCAT14(bVar135,(uint)CONCAT11(*pbVar59,pbVar59[1])))
                     & 0xffffffff;
            uVar138 = (ulong)CONCAT15(bVar142,CONCAT14(auVar149[4],
                                                       (uint)CONCAT11(auVar156[0] | auVar149[1],
                                                                      auVar149[0]))) & 0xffffffff;
            uVar154 = (ulong)CONCAT11((byte)(uVar155 >> 8) & bVar130,(byte)uVar155 & bVar129);
            uVar144 = (ulong)CONCAT11((byte)(uVar144 >> 8) & bVar130,(byte)uVar144 & bVar129);
            uVar155 = (ulong)CONCAT15(bVar153,CONCAT14(auVar158[4],
                                                       (uint)CONCAT11(auVar162[0] | auVar158[1],
                                                                      auVar158[0]))) & 0xffffffff;
            uVar138 = (ulong)CONCAT11((byte)(uVar138 >> 8) & bVar130,(byte)uVar138 & bVar129);
            ppcVar116[9] = pcVar115 + CONCAT11(bVar134 & bVar130,bVar141 & bVar129);
            ppcVar116[8] = pcVar115 + CONCAT11((byte)(uVar33 >> 8) & bVar130,(byte)uVar33 & bVar129)
            ;
            ppcVar116[0xb] =
                 pcVar115 +
                 (ushort)(CONCAT19(bVar152 & bVar130,CONCAT18(auVar161[4] & bVar129,uVar144)) >>
                         0x40);
            ppcVar116[10] = pcVar115 + uVar144;
            ppcVar116[0xd] = pcVar115 + CONCAT11(bVar148 & bVar130,bVar136 & bVar129);
            ppcVar116[0xc] =
                 pcVar115 + CONCAT11((byte)(uVar143 >> 8) & bVar130,(byte)uVar143 & bVar129);
            ppcVar116[0xf] =
                 pcVar115 +
                 (ushort)(CONCAT19(bVar157 & bVar130,CONCAT18(auVar159[4] & bVar129,uVar154)) >>
                         0x40);
            ppcVar116[0xe] = pcVar115 + uVar154;
            ppcVar116[5] = pcVar115 + CONCAT11(bVar133 & bVar130,bVar137 & bVar129);
            ppcVar116[4] = pcVar115 + CONCAT11((byte)(uVar41 >> 8) & bVar130,(byte)uVar41 & bVar129)
            ;
            ppcVar116[7] = pcVar115 +
                           (ushort)(CONCAT19(bVar142 & bVar130,
                                             CONCAT18(auVar149[4] & bVar129,uVar138)) >> 0x40);
            ppcVar116[6] = pcVar115 + uVar138;
            ppcVar116[1] = pcVar115 + CONCAT11(bVar132 & bVar130,bVar135 & bVar129);
            *ppcVar116 = pcVar115 + CONCAT11((byte)(uVar32 >> 8) & bVar130,(byte)uVar32 & bVar129);
            ppcVar116[3] = pcVar115 + CONCAT11(bVar153 & bVar130,auVar158[4] & bVar129);
            ppcVar116[2] = pcVar115 +
                           CONCAT11((byte)(uVar155 >> 8) & bVar130,(byte)uVar155 & bVar129);
            ppcVar116 = ppcVar116 + 0x10;
          } while (uVar107 != 0);
          if (uVar124 != uVar102) goto LAB_01076c98;
        }
        uVar117 = (ulong)(int)uVar117;
      }
      if ((bVar131 < 4) || ((long)ppcVar90 + ((uVar117 * 8 + -0x28) - (long)pcVar126) < 0x20)) {
        uVar112 = 0;
        uVar124 = uVar117;
LAB_01076cec:
        lVar94 = uVar95 - uVar112;
        pcVar61 = pcVar126 + uVar112 * 8 + 0x28;
        do {
          lVar94 = lVar94 + -1;
          ppcVar90[uVar124] = *(char **)pcVar61;
          uVar124 = uVar124 + 1;
          pcVar61 = pcVar61 + 8;
        } while (lVar94 != 0);
      }
      else {
        uVar112 = uVar95 & 0xfc;
        uVar102 = uVar95 & 0xfc;
        uVar124 = uVar117 + uVar112;
        ppcVar116 = ppcVar90 + uVar117 + 2;
        pcVar61 = pcVar126 + 0x38;
        do {
          pcVar76 = pcVar61 + -8;
          pcVar75 = *(char **)(pcVar61 + -0x10);
          pcVar73 = *(char **)(pcVar61 + 8);
          pcVar74 = *(char **)pcVar61;
          uVar102 = uVar102 - 4;
          pcVar61 = pcVar61 + 0x20;
          ppcVar116[-1] = *(char **)pcVar76;
          ppcVar116[-2] = pcVar75;
          ppcVar116[1] = pcVar73;
          *ppcVar116 = pcVar74;
          ppcVar116 = ppcVar116 + 4;
        } while (uVar102 != 0);
        if (uVar112 != uVar95) goto LAB_01076cec;
      }
      local_1d0 = (char *)CONCAT44(local_1d0._4_4_,(int)uVar124);
    }
    uVar80 = *(ushort *)(pcVar126 + 0x18);
    uVar14 = *(ushort *)(pcVar126 + 0x12);
    if (ppcVar108 < pcVar115 + (ulong)uVar80 * 2 + (ulong)uVar14) {
      pcVar61 = (char *)((long)ppcVar108 + 2);
      pcVar76 = pcVar115 + (ulong)uVar14 + (ulong)uVar80 * 2;
      uVar112 = (ulong)(int)uVar124;
      pcVar75 = pcVar76;
      if (pcVar76 <= pcVar61) {
        pcVar75 = pcVar61;
      }
      pcVar75 = pcVar75 + ~(ulong)ppcVar108;
      if (pcVar75 < (char *)0xe) {
LAB_01076d60:
        uVar102 = uVar112;
      }
      else {
        if (pcVar76 <= pcVar61) {
          pcVar76 = pcVar61;
        }
        ppcVar116 = ppcVar90 + uVar112;
        if (((&local_1d0 < ppcVar90 + uVar112 + ((ulong)(pcVar76 + ~(ulong)ppcVar108) >> 1) + 1 &&
              ppcVar116 < (char **)((ulong)&local_1d0 | 4)) ||
            (ppcVar116 <
             pcVar61 + (((long)ppcVar108 - (long)pcVar76 ^ 0xffffffffffffffffU) & 0xfffffffffffffffe
                       ) &&
             ppcVar108 < ppcVar90 + uVar112 + ((ulong)(pcVar76 + ~(ulong)ppcVar108) >> 1) + 1)) ||
           (&local_1d0 <
            pcVar61 + (((long)ppcVar108 - (long)pcVar76 ^ 0xffffffffffffffffU) & 0xfffffffffffffffe)
            && ppcVar108 < (char **)((ulong)&local_1d0 | 4))) goto LAB_01076d60;
        uVar95 = ((ulong)pcVar75 >> 1) + 1;
        if (pcVar75 < (char *)0x1e) {
          uVar107 = 0;
          uVar102 = uVar112;
LAB_01076eb8:
          uVar117 = uVar95 & 0xfffffffffffffff8;
          pbVar59 = (byte *)((long)ppcVar108 + uVar107 * 2);
          lVar94 = uVar107 - uVar117;
          uVar124 = uVar102 & 0xffffffff;
          ppcVar108 = (char **)((long)ppcVar108 + uVar117 * 2);
          uVar102 = uVar117 + uVar112;
          ppcVar116 = ppcVar90 + uVar112 + uVar107;
          do {
            bVar131 = *pbVar59;
            pbVar48 = pbVar59 + 1;
            bVar132 = pbVar59[2];
            bVar134 = pbVar59[3];
            pbVar49 = pbVar59 + 4;
            pbVar50 = pbVar59 + 5;
            pbVar51 = pbVar59 + 6;
            pbVar52 = pbVar59 + 7;
            pbVar53 = pbVar59 + 8;
            pbVar54 = pbVar59 + 9;
            bVar133 = pbVar59[10];
            bVar135 = pbVar59[0xb];
            pbVar55 = pbVar59 + 0xc;
            pbVar56 = pbVar59 + 0xd;
            pbVar57 = pbVar59 + 0xe;
            pbVar58 = pbVar59 + 0xf;
            pbVar59 = pbVar59 + 0x10;
            lVar94 = lVar94 + 8;
            uVar82 = (int)uVar124 + 8;
            uVar124 = (ulong)uVar82;
            uVar92 = (uint)CONCAT12(bVar133,(ushort)*pbVar53);
            uVar84 = (uint)CONCAT12(bVar132,(ushort)bVar131);
            uVar99 = (uint)CONCAT12(bVar135,(ushort)*pbVar54);
            uVar86 = (uint)CONCAT12(bVar134,(ushort)*pbVar48);
            auVar23._5_3_ = 0;
            auVar23._0_5_ = CONCAT14(bVar133,uVar92) & 0xff0000ffff;
            auVar23[8] = *pbVar55;
            auVar23._9_3_ = 0;
            auVar23[0xc] = *pbVar57;
            auVar23._13_3_ = 0;
            auVar24._5_3_ = 0;
            auVar24._0_5_ = CONCAT14(bVar133,uVar92) & 0xff0000ffff;
            auVar24[8] = *pbVar55;
            auVar24._9_3_ = 0;
            auVar24[0xc] = *pbVar57;
            auVar24._13_3_ = 0;
            auVar127 = NEON_ext(auVar23,auVar24,8,1);
            auVar27._5_3_ = 0;
            auVar27._0_5_ = CONCAT14(bVar132,uVar84) & 0xff0000ffff;
            auVar27[8] = *pbVar49;
            auVar27._9_3_ = 0;
            auVar27[0xc] = *pbVar51;
            auVar27._13_3_ = 0;
            auVar28._5_3_ = 0;
            auVar28._0_5_ = CONCAT14(bVar132,uVar84) & 0xff0000ffff;
            auVar28[8] = *pbVar49;
            auVar28._9_3_ = 0;
            auVar28[0xc] = *pbVar51;
            auVar28._13_3_ = 0;
            auVar145 = NEON_ext(auVar27,auVar28,8,1);
            auVar34._5_3_ = 0;
            auVar34._0_5_ = CONCAT14(bVar135,uVar99) & 0xff0000ffff;
            auVar34[8] = *pbVar56;
            auVar34._9_3_ = 0;
            auVar34[0xc] = *pbVar58;
            auVar34._13_3_ = 0;
            auVar35._5_3_ = 0;
            auVar35._0_5_ = CONCAT14(bVar135,uVar99) & 0xff0000ffff;
            auVar35[8] = *pbVar56;
            auVar35._9_3_ = 0;
            auVar35[0xc] = *pbVar58;
            auVar35._13_3_ = 0;
            auVar149 = NEON_ext(auVar34,auVar35,8,1);
            auVar19._5_3_ = 0;
            auVar19._0_5_ = CONCAT14(bVar134,uVar86) & 0xff0000ffff;
            auVar19[8] = *pbVar50;
            auVar19._9_3_ = 0;
            auVar19[0xc] = *pbVar52;
            auVar19._13_3_ = 0;
            auVar20._5_3_ = 0;
            auVar20._0_5_ = CONCAT14(bVar134,uVar86) & 0xff0000ffff;
            auVar20[8] = *pbVar50;
            auVar20._9_3_ = 0;
            auVar20[0xc] = *pbVar52;
            auVar20._13_3_ = 0;
            auVar156 = NEON_ext(auVar19,auVar20,8,1);
            uVar107 = (ulong)CONCAT15(bVar133,CONCAT14(bVar135,(uint)CONCAT11(*pbVar53,*pbVar54))) &
                      0xffffffff;
            bVar141 = auVar127[4] | auVar149[5];
            bVar137 = auVar145[4] | auVar156[5];
            uVar112 = (ulong)CONCAT15(bVar132,CONCAT14(bVar134,(uint)CONCAT11(bVar131,*pbVar48))) &
                      0xffffffff;
            uVar41 = (ulong)CONCAT15(bVar141,CONCAT14(auVar149[4],
                                                      (uint)CONCAT11(auVar127[0] | auVar149[1],
                                                                     auVar149[0]))) & 0xffffffff;
            uVar32 = (ulong)CONCAT15(bVar137,CONCAT14(auVar156[4],
                                                      (uint)CONCAT11(auVar145[0] | auVar156[1],
                                                                     auVar156[0]))) & 0xffffffff;
            ppcVar116[5] = pcVar115 + CONCAT11(bVar133 & bVar130,bVar135 & bVar129);
            ppcVar116[4] = pcVar115 +
                           CONCAT11((byte)(uVar107 >> 8) & bVar130,(byte)uVar107 & bVar129);
            ppcVar116[7] = pcVar115 + CONCAT11(bVar141 & bVar130,auVar149[4] & bVar129);
            ppcVar116[6] = pcVar115 + CONCAT11((byte)(uVar41 >> 8) & bVar130,(byte)uVar41 & bVar129)
            ;
            ppcVar116[1] = pcVar115 + CONCAT11(bVar132 & bVar130,bVar134 & bVar129);
            *ppcVar116 = pcVar115 + CONCAT11((byte)(uVar112 >> 8) & bVar130,(byte)uVar112 & bVar129)
            ;
            ppcVar116[3] = pcVar115 + CONCAT11(bVar137 & bVar130,auVar156[4] & bVar129);
            ppcVar116[2] = pcVar115 + CONCAT11((byte)(uVar32 >> 8) & bVar130,(byte)uVar32 & bVar129)
            ;
            ppcVar116 = ppcVar116 + 8;
          } while (lVar94 != 0);
          local_1d0 = (char *)CONCAT44(local_1d0._4_4_,uVar82);
          if (uVar95 == uVar117) goto LAB_01076d98;
        }
        else {
          uVar107 = uVar95 & 0xfffffffffffffff0;
          uVar117 = uVar95 & 0xfffffffffffffff0;
          uVar102 = uVar107 + uVar112;
          ppcVar109 = ppcVar108;
          do {
            bVar131 = *(byte *)ppcVar109;
            pbVar53 = (byte *)((long)ppcVar109 + 1);
            bVar132 = *(byte *)((long)ppcVar109 + 2);
            bVar135 = *(byte *)((long)ppcVar109 + 3);
            pcVar60 = (char *)((long)ppcVar109 + 4);
            pcVar61 = (char *)((long)ppcVar109 + 5);
            pcVar62 = (char *)((long)ppcVar109 + 6);
            pcVar63 = (char *)((long)ppcVar109 + 7);
            ppcVar77 = ppcVar109 + 1;
            pbVar52 = (byte *)((long)ppcVar109 + 9);
            bVar133 = *(byte *)((long)ppcVar109 + 10);
            bVar137 = *(byte *)((long)ppcVar109 + 0xb);
            pcVar64 = (char *)((long)ppcVar109 + 0xc);
            pcVar65 = (char *)((long)ppcVar109 + 0xd);
            pcVar66 = (char *)((long)ppcVar109 + 0xe);
            pcVar67 = (char *)((long)ppcVar109 + 0xf);
            ppcVar78 = ppcVar109 + 2;
            pbVar51 = (byte *)((long)ppcVar109 + 0x11);
            bVar134 = *(byte *)((long)ppcVar109 + 0x12);
            bVar141 = *(byte *)((long)ppcVar109 + 0x13);
            pcVar68 = (char *)((long)ppcVar109 + 0x14);
            pcVar69 = (char *)((long)ppcVar109 + 0x15);
            pcVar70 = (char *)((long)ppcVar109 + 0x16);
            pcVar71 = (char *)((long)ppcVar109 + 0x17);
            ppcVar79 = ppcVar109 + 3;
            pbVar59 = (byte *)((long)ppcVar109 + 0x19);
            pcVar72 = (char *)((long)ppcVar109 + 0x1a);
            bVar136 = *(byte *)((long)ppcVar109 + 0x1b);
            pcVar73 = (char *)((long)ppcVar109 + 0x1c);
            pcVar74 = (char *)((long)ppcVar109 + 0x1d);
            pcVar75 = (char *)((long)ppcVar109 + 0x1e);
            pcVar76 = (char *)((long)ppcVar109 + 0x1f);
            ppcVar109 = ppcVar109 + 4;
            uVar117 = uVar117 - 0x10;
            uVar82 = (int)uVar124 + 0x10;
            uVar124 = (ulong)uVar82;
            uVar46 = (uint6)CONCAT14(*pcVar72,(uint)CONCAT12(*pcVar72,(ushort)*(byte *)ppcVar79)) &
                     0xffff0000ffff;
            auVar147._6_2_ = 0;
            auVar147._0_6_ = uVar46;
            auVar147[8] = *pcVar73;
            auVar147._9_3_ = 0;
            auVar147[0xc] = *pcVar75;
            auVar147._13_3_ = 0;
            uVar84 = (uint)CONCAT12(bVar134,(ushort)*(byte *)ppcVar78);
            auVar151._1_3_ = 0;
            auVar151[0] = *pbVar59;
            auVar151[4] = bVar136;
            auVar151._5_3_ = 0;
            auVar151[8] = *pcVar74;
            auVar151._9_3_ = 0;
            auVar151[0xc] = *pcVar76;
            auVar151._13_3_ = 0;
            uVar40 = (uint)CONCAT12(bVar133,(ushort)*(byte *)ppcVar77);
            auVar140._6_2_ = 0;
            auVar140._0_6_ =
                 (uint6)CONCAT14(bVar141,(uint)CONCAT12(bVar141,(ushort)*pbVar51)) & 0xffff0000ffff;
            auVar140[8] = *pcVar69;
            auVar140._9_3_ = 0;
            auVar140[0xc] = *pcVar71;
            auVar140._13_3_ = 0;
            uVar92 = (uint)CONCAT12(bVar132,(ushort)bVar131);
            uVar99 = (uint)CONCAT12(bVar137,(ushort)*pbVar52);
            uVar86 = (uint)CONCAT12(bVar135,(ushort)*pbVar53);
            auVar127 = NEON_ext(auVar147,auVar147,8,1);
            auVar29._5_3_ = 0;
            auVar29._0_5_ = CONCAT14(bVar134,uVar84) & 0xff0000ffff;
            auVar29[8] = *pcVar68;
            auVar29._9_3_ = 0;
            auVar29[0xc] = *pcVar70;
            auVar29._13_3_ = 0;
            auVar30._5_3_ = 0;
            auVar30._0_5_ = CONCAT14(bVar134,uVar84) & 0xff0000ffff;
            auVar30[8] = *pcVar68;
            auVar30._9_3_ = 0;
            auVar30[0xc] = *pcVar70;
            auVar30._13_3_ = 0;
            auVar145 = NEON_ext(auVar29,auVar30,8,1);
            auVar160 = NEON_ext(auVar151,auVar151,8,1);
            auVar25._5_3_ = 0;
            auVar25._0_5_ = CONCAT14(bVar133,uVar40) & 0xff0000ffff;
            auVar25[8] = *pcVar64;
            auVar25._9_3_ = 0;
            auVar25[0xc] = *pcVar66;
            auVar25._13_3_ = 0;
            auVar26._5_3_ = 0;
            auVar26._0_5_ = CONCAT14(bVar133,uVar40) & 0xff0000ffff;
            auVar26[8] = *pcVar64;
            auVar26._9_3_ = 0;
            auVar26[0xc] = *pcVar66;
            auVar26._13_3_ = 0;
            auVar156 = NEON_ext(auVar25,auVar26,8,1);
            auVar161 = NEON_ext(auVar140,auVar140,8,1);
            auVar36._5_3_ = 0;
            auVar36._0_5_ = CONCAT14(bVar132,uVar92) & 0xff0000ffff;
            auVar36[8] = *pcVar60;
            auVar36._9_3_ = 0;
            auVar36[0xc] = *pcVar62;
            auVar36._13_3_ = 0;
            auVar37._5_3_ = 0;
            auVar37._0_5_ = CONCAT14(bVar132,uVar92) & 0xff0000ffff;
            auVar37[8] = *pcVar60;
            auVar37._9_3_ = 0;
            auVar37[0xc] = *pcVar62;
            auVar37._13_3_ = 0;
            auVar162 = NEON_ext(auVar36,auVar37,8,1);
            bVar148 = (byte)(uVar46 >> 0x20);
            auVar42._5_3_ = 0;
            auVar42._0_5_ = CONCAT14(bVar137,uVar99) & 0xff0000ffff;
            auVar42[8] = *pcVar65;
            auVar42._9_3_ = 0;
            auVar42[0xc] = *pcVar67;
            auVar42._13_3_ = 0;
            auVar43._5_3_ = 0;
            auVar43._0_5_ = CONCAT14(bVar137,uVar99) & 0xff0000ffff;
            auVar43[8] = *pcVar65;
            auVar43._9_3_ = 0;
            auVar43[0xc] = *pcVar67;
            auVar43._13_3_ = 0;
            auVar149 = NEON_ext(auVar42,auVar43,8,1);
            auVar21._5_3_ = 0;
            auVar21._0_5_ = CONCAT14(bVar135,uVar86) & 0xff0000ffff;
            auVar21[8] = *pcVar61;
            auVar21._9_3_ = 0;
            auVar21[0xc] = *pcVar63;
            auVar21._13_3_ = 0;
            auVar22._5_3_ = 0;
            auVar22._0_5_ = CONCAT14(bVar135,uVar86) & 0xff0000ffff;
            auVar22[8] = *pcVar61;
            auVar22._9_3_ = 0;
            auVar22[0xc] = *pcVar63;
            auVar22._13_3_ = 0;
            auVar158 = NEON_ext(auVar21,auVar22,8,1);
            bVar157 = auVar127[4] | auVar160[5];
            uVar143 = (ulong)CONCAT15(bVar148,CONCAT14(bVar136,(uint)CONCAT11(*(byte *)ppcVar79,
                                                                              *pbVar59))) &
                      0xffffffff;
            bVar152 = auVar145[4] | auVar161[5];
            uVar33 = (ulong)CONCAT15(bVar134,CONCAT14(bVar141,(uint)CONCAT11(*(byte *)ppcVar78,
                                                                             *pbVar51))) &
                     0xffffffff;
            bVar142 = auVar156[4] | auVar149[5];
            uVar41 = (ulong)CONCAT15(bVar133,CONCAT14(bVar137,(uint)CONCAT11(*(byte *)ppcVar77,
                                                                             *pbVar52))) &
                     0xffffffff;
            uVar155 = (ulong)CONCAT15(bVar157,CONCAT14(auVar160[4],
                                                       (uint)CONCAT11(auVar127[0] | auVar160[1],
                                                                      auVar160[0]))) & 0xffffffff;
            uVar144 = (ulong)CONCAT15(bVar152,CONCAT14(auVar161[4],
                                                       (uint)CONCAT11(auVar145[0] | auVar161[1],
                                                                      auVar161[0]))) & 0xffffffff;
            bVar153 = auVar162[4] | auVar158[5];
            uVar32 = (ulong)CONCAT15(bVar132,CONCAT14(bVar135,(uint)CONCAT11(bVar131,*pbVar53))) &
                     0xffffffff;
            uVar138 = (ulong)CONCAT15(bVar142,CONCAT14(auVar149[4],
                                                       (uint)CONCAT11(auVar156[0] | auVar149[1],
                                                                      auVar149[0]))) & 0xffffffff;
            uVar154 = (ulong)CONCAT11((byte)(uVar155 >> 8) & bVar130,(byte)uVar155 & bVar129);
            uVar144 = (ulong)CONCAT11((byte)(uVar144 >> 8) & bVar130,(byte)uVar144 & bVar129);
            uVar155 = (ulong)CONCAT15(bVar153,CONCAT14(auVar158[4],
                                                       (uint)CONCAT11(auVar162[0] | auVar158[1],
                                                                      auVar158[0]))) & 0xffffffff;
            uVar138 = (ulong)CONCAT11((byte)(uVar138 >> 8) & bVar130,(byte)uVar138 & bVar129);
            ppcVar116[9] = pcVar115 + CONCAT11(bVar134 & bVar130,bVar141 & bVar129);
            ppcVar116[8] = pcVar115 + CONCAT11((byte)(uVar33 >> 8) & bVar130,(byte)uVar33 & bVar129)
            ;
            ppcVar116[0xb] =
                 pcVar115 +
                 (ushort)(CONCAT19(bVar152 & bVar130,CONCAT18(auVar161[4] & bVar129,uVar144)) >>
                         0x40);
            ppcVar116[10] = pcVar115 + uVar144;
            ppcVar116[0xd] = pcVar115 + CONCAT11(bVar148 & bVar130,bVar136 & bVar129);
            ppcVar116[0xc] =
                 pcVar115 + CONCAT11((byte)(uVar143 >> 8) & bVar130,(byte)uVar143 & bVar129);
            ppcVar116[0xf] =
                 pcVar115 +
                 (ushort)(CONCAT19(bVar157 & bVar130,CONCAT18(auVar160[4] & bVar129,uVar154)) >>
                         0x40);
            ppcVar116[0xe] = pcVar115 + uVar154;
            ppcVar116[5] = pcVar115 + CONCAT11(bVar133 & bVar130,bVar137 & bVar129);
            ppcVar116[4] = pcVar115 + CONCAT11((byte)(uVar41 >> 8) & bVar130,(byte)uVar41 & bVar129)
            ;
            ppcVar116[7] = pcVar115 +
                           (ushort)(CONCAT19(bVar142 & bVar130,
                                             CONCAT18(auVar149[4] & bVar129,uVar138)) >> 0x40);
            ppcVar116[6] = pcVar115 + uVar138;
            ppcVar116[1] = pcVar115 + CONCAT11(bVar132 & bVar130,bVar135 & bVar129);
            *ppcVar116 = pcVar115 + CONCAT11((byte)(uVar32 >> 8) & bVar130,(byte)uVar32 & bVar129);
            ppcVar116[3] = pcVar115 + CONCAT11(bVar153 & bVar130,auVar158[4] & bVar129);
            ppcVar116[2] = pcVar115 +
                           CONCAT11((byte)(uVar155 >> 8) & bVar130,(byte)uVar155 & bVar129);
            ppcVar116 = ppcVar116 + 0x10;
          } while (uVar117 != 0);
          local_1d0 = (char *)CONCAT44(local_1d0._4_4_,uVar82);
          if (uVar95 == uVar107) goto LAB_01076d98;
          if (((uint)uVar95 >> 3 & 1) != 0) goto LAB_01076eb8;
          ppcVar108 = (char **)((long)ppcVar108 + uVar107 * 2);
          uVar102 = uVar107 + uVar112;
        }
      }
      uVar124 = uVar102 & 0xffffffff;
      ppcVar116 = ppcVar90 + uVar102;
      do {
        cVar12 = *(char *)ppcVar108;
        pcVar61 = (char *)((long)ppcVar108 + 1);
        ppcVar108 = (char **)((long)ppcVar108 + 2);
        uVar82 = (int)uVar124 + 1;
        uVar124 = (ulong)uVar82;
        local_1d0 = (char *)CONCAT44(local_1d0._4_4_,uVar82);
        *ppcVar116 = pcVar115 + (CONCAT11(cVar12,*pcVar61) & uVar13);
        ppcVar116 = ppcVar116 + 1;
      } while (ppcVar108 < pcVar115 + (ulong)uVar80 * 2 + (ulong)uVar14);
    }
LAB_01076d98:
    uVar82 = (uint)uVar124;
    auStack_10c[uVar122 + 1] = uVar82;
    iVar125 = (int)((ulong)bVar10 * 4);
    if ((uVar122 < uVar104) && (bVar11 == 0)) {
      uVar86 = *(uint *)((long)&local_11c + uVar122 * 4);
      puVar2 = (____u8)((long)ppcVar1 + (long)iVar110 + (ulong)uVar83 * 2);
      *(short *)((long)ppcVar1 + (long)(int)uVar82 * 2) = (short)uVar86;
      uVar124 = (ulong)uVar86 & 0xffff;
      iVar110 = (int)uVar124 + iVar110;
      memcpyFast(puVar2,(____const_u8)alStack_e8[uVar122 + 1],uVar124);
      puVar2 = puVar2 + (ulong)bVar10 * 4;
      ppcVar90[(int)uVar82] = (char *)puVar2;
      uVar86 = (uint)*(ushort *)((long)ppcVar1 + (long)(int)uVar82 * 2) - iVar125;
      *(short *)((long)ppcVar1 + (long)(int)uVar82 * 2) = (short)uVar86;
      if (pcVar126[8] == '\0') {
        *(undefined4 *)puVar2 = *(undefined4 *)(*(long *)(pcVar126 + 0x50) + 8);
      }
      else if ((uVar86 & 0xffff) < 4) {
        puVar96 = (undefined1 *)((long)ppcVar90 + (long)iVar110 + uVar106 * 0x28);
        do {
          *puVar96 = 0;
          iVar110 = iVar110 + 1;
          uVar80 = *(short *)((long)ppcVar1 + (long)(int)uVar82 * 2) + 1;
          *(ushort *)((long)ppcVar1 + (long)(int)uVar82 * 2) = uVar80;
          puVar96 = puVar96 + 1;
        } while (uVar80 < 4);
      }
      uVar124 = (ulong)(uVar82 + 1);
      local_1d0 = (char *)CONCAT44(local_1d0._4_4_,uVar82 + 1);
    }
    uVar122 = uVar122 + 1;
  } while (uVar122 != uVar3);
  uVar122 = 0;
  iVar110 = 0;
  iVar16 = iVar125 + *(int *)(lVar88 + 0x38) + -0xc;
  do {
    pcVar115 = (&local_a8)[uVar122];
    uVar82 = auStack_10c[uVar122 + 1];
    local_1b0[iVar110] = *(char ***)(pcVar115 + 0x58);
    *(uint *)((long)local_1b0 + (long)iVar110 * 4 + 0x30) = uVar82;
    if (iVar110 == 0) {
      iVar110 = 0;
    }
    else {
      iVar110 = iVar110 - (uint)(uVar82 == *(uint *)((long)local_1b0 + (long)iVar110 * 4 + 0x2c));
    }
    if (bVar11 == 0) {
      iVar110 = iVar110 + 1;
      local_1b0[iVar110] = *(char ***)(lVar121 + 0x58);
      *(uint *)((long)local_1b0 + (long)iVar110 * 4 + 0x30) = uVar82 + 1;
    }
    iVar85 = iVar16 - *(int *)(pcVar115 + 0x14);
    *(int *)((long)&local_11c + uVar122 * 4) = iVar85;
    if (pcVar115[0xc] != '\0') {
      uVar124 = 0;
      do {
        uVar83 = (**(code **)(pcVar115 + 0x78))
                           (pcVar115,*(undefined8 *)(pcVar115 + uVar124 * 8 + 0x28));
        uVar124 = uVar124 + 1;
        iVar85 = iVar85 + (uVar83 & 0xffff) + 2;
        *(int *)((long)&local_11c + uVar122 * 4) = iVar85;
      } while (uVar124 < (byte)pcVar115[0xc]);
    }
    auStack_10c[uVar122 + 6] = uVar82;
    uVar122 = uVar122 + 1;
    iVar110 = iVar110 + 1;
  } while (uVar122 != uVar3);
  uVar86 = (uint)local_1d0;
  local_298 = (ulong)local_1d0 & 0xffffffff;
  uVar122 = 0;
  lVar111 = uVar106 * 0x20;
  lVar94 = (long)(int)(uint)local_1d0;
  uVar83 = uVar5 + 1;
LAB_010774e8:
  do {
    piVar103 = (int *)((long)&local_11c + uVar122 * 4);
    iVar110 = *piVar103;
    uVar99 = (uint)bVar11;
    if (iVar16 < iVar110) {
      lVar105 = uVar122 + 1;
      do {
        if ((int)uVar83 <= lVar105) {
          if (3 < uVar122) {
            *piVar103 = iVar110;
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11f5e,&DAT_01004379);
            uVar122 = 0;
            uVar82 = 0xb;
            goto LAB_01077a9c;
          }
          uVar83 = (int)uVar122 + 2;
          *(undefined4 *)((long)&local_11c + lVar105 * 4) = 0;
          auStack_10c[uVar122 + 7] = uVar86;
        }
        uVar82 = auStack_10c[uVar122 + 6];
        lVar118 = (long)(int)uVar82;
        uVar124 = lVar118 - 1;
        uVar80 = *(ushort *)((long)ppcVar1 + uVar124 * 2);
        uVar84 = (uint)uVar80;
        if (uVar80 == 0) {
          uVar84 = computeCellSize(&local_1d0,lVar118 + -1);
        }
        iVar85 = (uVar84 & 0xffff) + 2;
        iVar100 = iVar85;
        if (uVar99 == 0) {
          if ((int)uVar82 < (int)uVar86) {
            uVar80 = *(ushort *)((long)ppcVar1 + lVar118 * 2);
            uVar84 = (uint)uVar80;
            if (uVar80 == 0) {
              uVar84 = computeCellSize(&local_1d0,uVar82);
            }
            iVar100 = (uVar84 & 0xffff) + 2;
          }
          else {
            iVar100 = 0;
          }
        }
        iVar110 = iVar110 - iVar85;
        *(int *)((long)&local_11c + lVar105 * 4) =
             *(int *)((long)&local_11c + lVar105 * 4) + iVar100;
        auStack_10c[uVar122 + 6] = (uint)uVar124;
      } while (iVar16 < iVar110);
    }
    else {
      uVar124 = (ulong)auStack_10c[uVar122 + 6];
    }
    iVar85 = (int)uVar124;
    *(int *)((long)&local_11c + uVar122 * 4) = iVar110;
    if (iVar85 < (int)uVar86) {
      lVar118 = (long)iVar85;
      puVar119 = (ushort *)((long)ppcVar90 + (long)iVar85 * 2 + lVar111 + 2);
      lVar105 = lVar94 - lVar118;
      do {
        lVar118 = lVar118 + 1;
        uVar82 = (uint)puVar119[-1];
        if (puVar119[-1] == 0) {
          uVar82 = computeCellSize(&local_1d0,uVar124 & 0xffffffff);
        }
        iVar85 = (uVar82 & 0xffff) + 2;
        iVar110 = iVar85 + iVar110;
        if (iVar16 < iVar110) {
          if (uVar122 == 0) {
            uVar82 = 0;
          }
          else {
            uVar82 = auStack_10c[uVar122 + 5];
          }
          if ((int)uVar82 < (int)uVar124) {
            uVar122 = uVar122 + 1;
            if ((long)(int)uVar83 <= (long)uVar122) goto LAB_010776f4;
            goto LAB_010774e8;
          }
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11f7f,&DAT_01004379);
          uVar122 = 0;
          uVar82 = 0xb;
          goto LAB_01077a9c;
        }
        uVar82 = (int)uVar124 + 1;
        uVar124 = (ulong)uVar82;
        *piVar103 = iVar110;
        auStack_10c[uVar122 + 6] = uVar82;
        if (uVar99 == 0) {
          if (lVar118 < lVar94) {
            uVar84 = (uint)*puVar119;
            if (*puVar119 == 0) {
              uVar84 = computeCellSize(&local_1d0,uVar82);
            }
            iVar85 = (uVar84 & 0xffff) + 2;
          }
          else {
            iVar85 = 0;
          }
        }
        lVar105 = lVar105 + -1;
        puVar119 = puVar119 + 1;
        auStack_10c[uVar122 - 3] = auStack_10c[uVar122 - 3] - iVar85;
      } while (lVar105 != 0);
    }
    uVar122 = uVar122 + 1;
    uVar83 = (uint)uVar122;
  } while ((long)uVar122 < (long)(int)uVar83);
LAB_010776f4:
  uVar124 = (ulong)uVar83;
  uVar122 = (ulong)(uVar83 - 1);
  do {
    if ((int)uVar122 < 1) {
      bVar11 = **(byte **)(pcVar93 + 0x50);
      if (0 < (int)uVar83) {
        uVar122 = 0;
        goto LAB_01077c44;
      }
      uVar122 = 0;
      goto LAB_01077de4;
    }
    uVar106 = uVar122 - 1;
    uVar82 = auStack_10c[uVar122 + 5];
    iVar110 = *(int *)((long)&local_11c + uVar122 * 4);
    iVar85 = *(int *)((long)&local_11c + uVar106 * 4);
    if (*(short *)((long)ppcVar1 + (long)(int)(uVar82 - uVar99) * 2) == 0) {
      computeCellSize(&local_1d0,uVar82 - uVar99);
    }
    lVar94 = (long)(int)uVar82 + 1;
    lVar105 = (long)ppcVar90 + (long)(int)uVar82 * 2 + lVar111;
    iVar100 = 0;
    if (uVar122 != uVar83 - 1) {
      iVar100 = -2;
    }
    do {
      uVar84 = uVar82 - 1;
      if (*(short *)(lVar105 + -2) == 0) {
        computeCellSize(&local_1d0,uVar82 - 1);
        if (iVar110 != 0) goto LAB_0107781c;
LAB_010777c8:
        uVar92 = (uint)*(ushort *)(lVar105 + -2);
        iVar110 = *(ushort *)(lVar105 + (ulong)bVar11 * -2) + 2;
      }
      else {
        if (iVar110 == 0) goto LAB_010777c8;
LAB_0107781c:
        if ((bVar8 & 1) != 0) break;
        uVar92 = (uint)*(ushort *)(lVar105 + -2);
        iVar4 = iVar110 + (uint)*(ushort *)(lVar105 + (ulong)bVar11 * -2) + 2;
        if ((int)((iVar85 + iVar100) - uVar92) < iVar4) break;
        iVar110 = iVar4;
      }
      lVar94 = lVar94 + -1;
      lVar105 = lVar105 + -2;
      iVar85 = (iVar85 - uVar92) + -2;
      auStack_10c[uVar122 + 5] = uVar84;
      uVar82 = uVar84;
    } while (1 < lVar94);
    *(int *)((long)&local_11c + uVar122 * 4) = iVar110;
    *(int *)((long)&local_11c + uVar106 * 4) = iVar85;
    if (uVar122 == 1) {
      uVar84 = 0;
    }
    else {
      uVar84 = auStack_10c[uVar122 + 4];
    }
    uVar122 = uVar106;
  } while ((int)uVar84 < (int)uVar82);
  uVar82 = 0xb;
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11fa9,&DAT_01004379);
  uVar122 = 0;
  goto LAB_01076a5c;
LAB_01077c44:
  do {
    if (uVar104 < uVar122) {
      uVar82 = local_120;
      if ((bVar8 & 1) != 0) {
        uVar82 = 1;
      }
      uVar82 = allocateBtreePage(lVar88,&local_88,&local_120,uVar82,0);
      iStack_8c = uVar82;
      if (uVar82 != 0) goto LAB_01076a5c;
      lVar94 = CONCAT44(uStack_84,local_88);
      zeroPage(lVar94,bVar11);
      alStack_e8[uVar122 + 3] = lVar94;
      cVar12 = *(char *)(lVar88 + 0x21);
      auStack_10c[uVar122 + 1] = uVar86;
      if (cVar12 != '\0') {
        ptrmapPut(lVar88,*(undefined4 *)(lVar94 + 4),5,*(undefined4 *)(lVar121 + 4),&iStack_8c);
        uVar82 = iStack_8c;
        goto joined_r0x01077c30;
      }
    }
    else {
      pcVar93 = (&local_a8)[uVar122];
      (&local_a8)[uVar122] = (char *)0x0;
      alStack_e8[uVar122 + 3] = (long)pcVar93;
      lVar94 = *(long *)(pcVar93 + 0x70);
      lVar111 = *(long *)(lVar94 + 0x28);
      if (((*(byte *)(lVar94 + 0x34) >> 2 & 1) == 0) ||
         (*(uint *)(lVar111 + 0x20) < *(uint *)(lVar94 + 0x30))) {
        uVar82 = *(int *)(lVar111 + 0x30);
        if (uVar82 == 0) {
          if (*(uint *)(lVar111 + 0xc0) < *(uint *)(lVar111 + 0xb8)) {
            uVar82 = pagerWriteLargeSector();
          }
          else {
            uVar82 = pager_write();
          }
        }
      }
      else if (*(int *)(lVar111 + 0x80) == 0) {
        uVar82 = 0;
      }
      else {
        uVar82 = subjournalPageIfRequired();
      }
      sVar98 = 1;
      if (uVar91 - iVar81 == uVar122) {
        sVar98 = 2;
      }
      iStack_8c = uVar82;
      if ((sVar98 != *(short *)(*(long *)(pcVar93 + 0x70) + 0x36)) && (uVar82 == 0)) {
        uVar122 = (ulong)((int)uVar122 + 1);
        uVar82 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11fca,&DAT_01004379);
        goto LAB_01076a5c;
      }
joined_r0x01077c30:
      iStack_8c = uVar82;
      if (uVar82 != 0) {
        uVar122 = (ulong)((int)uVar122 + 1);
        goto LAB_01076a5c;
      }
    }
    uVar122 = uVar122 + 1;
  } while (uVar124 != uVar122);
  uVar122 = 0;
  do {
    uVar82 = *(uint *)(alStack_e8[uVar122 + 3] + 4);
    lVar94 = *(long *)(alStack_e8[uVar122 + 3] + 0x70);
    local_150[uVar122] = uVar82;
    uVar15 = *(undefined2 *)(lVar94 + 0x34);
    local_13c[uVar122] = uVar82;
    local_15a[uVar122] = uVar15;
    if (uVar122 != 0) {
      uVar106 = 0;
      do {
        if (local_13c[uVar106] == uVar82) {
          uVar82 = 0xb;
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11ff8,&DAT_01004379);
          uVar122 = uVar124;
          goto LAB_01076a5c;
        }
        uVar106 = uVar106 + 1;
      } while (uVar122 != uVar106);
    }
    uVar122 = uVar122 + 1;
  } while (uVar122 != uVar124);
  uVar122 = 0;
  do {
    if (uVar83 == 1) {
      uVar112 = 0;
    }
    else {
      uVar112 = 0;
      uVar106 = 1;
      do {
        uVar82 = (uint)uVar106;
        if (local_150[uVar112] <= local_150[uVar106]) {
          uVar82 = (uint)uVar112;
        }
        uVar112 = (ulong)uVar82;
        uVar106 = uVar106 + 1;
      } while (uVar124 != uVar106);
    }
    local_1ec = local_150[uVar112];
    local_150[uVar112] = 0xffffffff;
    if (uVar122 != uVar112) {
      if (uVar122 < uVar112) {
        sqlite3PagerRekey(*(undefined8 *)(alStack_e8[uVar112 + 3] + 0x70),
                          (int)uVar112 + *(int *)(lVar88 + 0x40) + 1,0);
      }
      lVar94 = alStack_e8[uVar122 + 3];
      sqlite3PagerRekey(*(undefined8 *)(lVar94 + 0x70),local_1ec,local_15a[uVar112]);
      *(uint *)(lVar94 + 4) = local_1ec;
    }
    uVar122 = uVar122 + 1;
  } while (uVar122 != uVar124);
  uVar122 = (ulong)uVar83;
LAB_01077de4:
  uVar91 = (uint)uVar122;
  auVar18[8] = 0xf8;
  auVar18._0_8_ = 0xfffffff0ffffffe8;
  pcVar93 = (char *)(&local_d0)[(int)(uVar91 - 1)];
  uVar17 = *(undefined4 *)(pcVar93 + 4);
  auVar128._4_4_ = uVar17;
  auVar128._0_4_ = uVar17;
  auVar128._8_4_ = uVar17;
  auVar128._12_4_ = uVar17;
  local_120 = local_1ec;
  auVar18[9] = 0xff;
  auVar18[10] = 0xff;
  auVar18[0xb] = 0xff;
  auVar18._12_4_ = 0;
  auVar127 = NEON_ushl(auVar128,auVar18,4);
  *puVar120 = CONCAT13(auVar127[0xc],CONCAT12(auVar127[8],CONCAT11(auVar127[4],auVar127[0])));
  if (((bVar11 >> 3 & 1) == 0) && (uVar3 != uVar91)) {
    ppcVar90 = (char **)&local_d0;
    if ((int)uVar91 <= (int)uVar3) {
      ppcVar90 = &local_a8;
    }
    *(undefined4 *)(*(long *)(pcVar93 + 0x50) + 8) =
         *(undefined4 *)(*(long *)(ppcVar90[uVar104] + 0x50) + 8);
  }
  if ((*(char *)(lVar88 + 0x21) != '\0') && (0 < (int)uVar86)) {
    uVar104 = 0;
    iVar110 = 0;
    pcVar93 = (char *)CONCAT44(local_d0._4_4_,(int)local_d0);
    iVar85 = 0;
    uVar124 = (ulong)((uint)*(ushort *)(pcVar93 + 0x18) + (uint)(byte)pcVar93[0xc]);
    pcVar115 = pcVar93;
    do {
      if (uVar104 == uVar124) {
        lVar94 = (long)iVar110;
        do {
          lVar94 = lVar94 + 1;
          iVar110 = iVar110 + 1;
          ppcVar90 = (char **)&local_d0;
          if ((long)uVar122 <= lVar94) {
            ppcVar90 = &local_a8;
          }
          pcVar115 = ppcVar90[lVar94];
          uVar124 = (ulong)((int)uVar124 + (uint)(uVar99 == 0) + (uint)*(ushort *)(pcVar115 + 0x18)
                           + (uint)(byte)pcVar115[0xc]);
        } while (uVar104 == uVar124);
      }
      puVar120 = (uint *)local_1c0[uVar104];
      if (uVar104 == auStack_10c[(long)iVar85 + 6]) {
        pcVar93 = (char *)(&local_d0)[(long)iVar85 + 1];
        iVar85 = (int)((long)iVar85 + 1);
        if (uVar99 != 0) goto LAB_01077f20;
      }
      else {
LAB_01077f20:
        if (((((int)uVar91 <= iVar110) || (*(uint *)(pcVar93 + 4) != local_13c[iVar110])) ||
            (puVar120 < *(uint **)(pcVar115 + 0x50))) || (*(uint **)(pcVar115 + 0x58) <= puVar120))
        {
          if (bVar10 == 0) {
            uVar82 = (*puVar120 & 0xff00ff00) >> 8 | (*puVar120 & 0xff00ff) << 8;
            ptrmapPut(lVar88,uVar82 >> 0x10 | uVar82 << 0x10,5,*(undefined4 *)(pcVar93 + 4),
                      &iStack_8c);
          }
          uVar80 = *(ushort *)((long)local_1b8 + uVar104 * 2);
          if (uVar80 == 0) {
            uVar80 = computeCellSize(&local_1d0,uVar104 & 0xffffffff);
          }
          if ((*(ushort *)(pcVar93 + 0x10) < uVar80) && (iStack_8c == 0)) {
            (**(code **)(pcVar93 + 0x80))(pcVar93,puVar120,&local_88);
            if (local_74 < local_78) {
              if ((*(uint **)(pcVar115 + 0x58) < puVar120) ||
                 ((uint *)((long)puVar120 + (ulong)local_74) <= *(uint **)(pcVar115 + 0x58))) {
                uVar82 = *(uint *)((long)puVar120 + ((ulong)local_72 - 4));
                uVar82 = (uVar82 & 0xff00ff00) >> 8 | (uVar82 & 0xff00ff) << 8;
                ptrmapPut(*(undefined8 *)(pcVar93 + 0x48),uVar82 >> 0x10 | uVar82 << 0x10,3,
                          *(undefined4 *)(pcVar93 + 4),&iStack_8c);
              }
              else {
                sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x105a9,
                            &DAT_01004379);
                iStack_8c = 0xb;
              }
            }
          }
          uVar82 = iStack_8c;
          if (iStack_8c != 0) goto LAB_01077a9c;
          local_298 = (ulong)local_1d0 & 0xffffffff;
        }
      }
      uVar104 = uVar104 + 1;
    } while ((long)uVar104 < (long)(int)local_298);
  }
  ppcVar1 = local_1b8;
  ppcVar90 = local_1c0;
  if (1 < (int)uVar91) {
    uVar104 = 0;
    iVar110 = 0;
    do {
      lVar94 = alStack_e8[uVar104 + 3];
      ppcVar108 = (char **)((long)puVar89 + (long)iVar110);
      ppcVar116 = (char **)ppcVar90[(int)auStack_10c[uVar104 + 6]];
      uVar82 = (uint)*(ushort *)((long)ppcVar1 + (long)(int)auStack_10c[uVar104 + 6] * 2);
      uVar86 = uVar82 + iVar125;
      if (*(char *)(lVar94 + 8) == '\0') {
        *(undefined4 *)(*(long *)(lVar94 + 0x50) + 8) = *(undefined4 *)ppcVar116;
      }
      else if (uVar99 == 0) {
        ppcVar116 = (char **)((long)ppcVar116 + -4);
        if (uVar82 == 4) {
          uVar86 = (**(code **)(lVar121 + 0x78))(lVar121,ppcVar116);
          uVar86 = uVar86 & 0xffff;
        }
      }
      else {
        (**(code **)(lVar94 + 0x80))
                  (lVar94,(ppcVar90 + (int)auStack_10c[uVar104 + 6])[-1],&local_88);
        iVar85 = sqlite3PutVarint((char *)((long)ppcVar108 + 4),CONCAT44(uStack_84,local_88));
        uVar86 = iVar85 + 4;
        ppcVar116 = ppcVar108;
        ppcVar108 = (char **)0x0;
      }
      pppcVar97 = &local_1b8;
      piVar103 = (int *)&local_180;
      do {
        iVar85 = *piVar103;
        pppcVar97 = pppcVar97 + 1;
        piVar103 = piVar103 + 1;
      } while ((long)iVar85 <= (long)uVar104);
      if ((ppcVar116 <= *pppcVar97) && (*pppcVar97 < (char **)((long)ppcVar116 + (long)(int)uVar86))
         ) {
        uVar82 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12095,&DAT_01004379);
        goto LAB_01077a9c;
      }
      insertCell(lVar121,iVar81 + (int)uVar104,ppcVar116,uVar86,ppcVar108,
                 *(undefined4 *)(lVar94 + 4),&iStack_8c);
      uVar82 = iStack_8c;
      if (iStack_8c != 0) goto LAB_01077a9c;
      uVar104 = uVar104 + 1;
      iVar110 = uVar86 + iVar110;
    } while (uVar104 != uVar91 - 1);
  }
  uVar84 = local_f8[1];
  uVar86 = 1 - uVar91;
  if ((int)uVar86 < (int)uVar91) {
    iVar81 = uVar91 * 2 + -1;
    do {
      uVar82 = -uVar86;
      if (-1 < (int)uVar86) {
        uVar82 = uVar86;
      }
      uVar104 = (ulong)uVar82;
      if (*(char *)((long)local_13c + uVar104 + 0x14) == '\0') {
        if ((int)uVar86 < 0) {
          if ((int)auStack_10c[(long)(int)uVar82 + 5] <= (int)auStack_10c[(int)uVar82])
          goto LAB_0107823c;
        }
        else {
          if (uVar86 == 0) {
            iVar110 = 0;
            uVar124 = 0;
            uVar82 = uVar84;
          }
          else {
LAB_0107823c:
            uVar124 = local_298;
            if (uVar82 <= uVar5) {
              uVar124 = (ulong)(auStack_10c[uVar104] + (uint)(uVar99 == 0));
            }
            iVar110 = auStack_10c[uVar104 + 5] + (uint)(uVar99 == 0);
            uVar82 = auStack_10c[uVar104 + 6] - iVar110;
          }
          lVar94 = alStack_e8[uVar104 + 3];
          uVar82 = editPage(lVar94,uVar124,iVar110,uVar82,&local_1d0);
          if (uVar82 != 0) goto LAB_01077a9c;
          iVar110 = *(int *)((long)&local_11c + uVar104 * 4);
          *(undefined1 *)((long)local_13c + uVar104 + 0x14) = 1;
          *(int *)(lVar94 + 0x14) = iVar16 - iVar110;
        }
      }
      iVar81 = iVar81 + -1;
      uVar86 = uVar86 + 1;
    } while (iVar81 != 0);
  }
  iStack_8c = 0;
  if (((cVar7 == '\x01') && (*(short *)(lVar121 + 0x18) == 0)) &&
     (lVar94 = CONCAT44(local_d0._4_4_,(int)local_d0),
     (int)(uint)*(byte *)(lVar121 + 9) <= *(int *)(lVar94 + 0x14))) {
    iStack_8c = defragmentPage(lVar94,0xffffffff);
    copyNodeContent(lVar94,lVar121,&iStack_8c);
    uVar82 = iStack_8c;
    if (iStack_8c == 0) {
      uVar82 = freePage2(*(undefined8 *)(lVar94 + 0x48),lVar94,*(undefined4 *)(lVar94 + 4));
    }
  }
  else {
    uVar82 = 0;
    if (((0 < (int)uVar83) && (*(char *)(lVar88 + 0x21) != '\0')) && (bVar10 == 0)) {
      uVar104 = uVar122;
      plVar113 = &local_d0;
      do {
        uVar82 = *(uint *)(*(long *)(*plVar113 + 0x50) + 8);
        uVar82 = (uVar82 & 0xff00ff00) >> 8 | (uVar82 & 0xff00ff) << 8;
        ptrmapPut(lVar88,uVar82 >> 0x10 | uVar82 << 0x10,5,*(undefined4 *)(*plVar113 + 4),&iStack_8c
                 );
        uVar104 = uVar104 - 1;
        plVar113 = plVar113 + 1;
      } while (uVar104 != 0);
      uVar82 = iStack_8c;
    }
  }
  if ((int)uVar91 <= (int)uVar5) {
    ppcVar90 = &local_a8 + uVar122;
    if ((int)uVar83 <= (int)uVar5) {
      uVar83 = uVar5;
    }
    lVar88 = (uVar83 - uVar122) + 1;
    do {
      if (uVar82 == 0) {
        pcVar93 = *ppcVar90;
        uVar82 = freePage2(*(undefined8 *)(pcVar93 + 0x48),pcVar93,*(undefined4 *)(pcVar93 + 4));
      }
      lVar88 = lVar88 + -1;
      ppcVar90 = ppcVar90 + 1;
    } while (lVar88 != 0);
  }
LAB_01076a5c:
  ppcVar90 = local_1c0;
  uVar91 = (uint)uVar122;
  if (local_1c0 != (char **)0x0) {
    if (sqlite3Config != 0) {
      iVar81 = (*DAT_01118580)(local_1c0);
      sqlite3Stat = sqlite3Stat - iVar81;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(ppcVar90);
  }
LAB_01076ab0:
  if (local_a8 != (char *)0x0) {
    lVar88 = *(long *)(local_a8 + 0x70);
    if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar94 = *(long *)(lVar88 + 0x28);
      *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
      *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
      *(long *)(lVar94 + 0xa8) = lVar88;
      (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                (*(long **)(lVar94 + 0x48),
                 *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                 *(undefined8 *)(lVar88 + 8));
    }
  }
  if (uVar5 != 0) {
    if (local_a0 != 0) {
      lVar88 = *(long *)(local_a0 + 0x70);
      if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar94 = *(long *)(lVar88 + 0x28);
        *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
        *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
        *(long *)(lVar94 + 0xa8) = lVar88;
        (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                  (*(long **)(lVar94 + 0x48),
                   *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                   *(undefined8 *)(lVar88 + 8));
      }
    }
    if (uVar3 != 2) {
      if (local_98 != 0) {
        lVar88 = *(long *)(local_98 + 0x70);
        if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar94 = *(long *)(lVar88 + 0x28);
          *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
          *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
          *(long *)(lVar94 + 0xa8) = lVar88;
          (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                    (*(long **)(lVar94 + 0x48),
                     *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                     *(undefined8 *)(lVar88 + 8));
        }
      }
      if ((uVar3 != 3) && (CONCAT44(iStack_8c,local_90) != 0)) {
        lVar88 = *(long *)(CONCAT44(iStack_8c,local_90) + 0x70);
        if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar94 = *(long *)(lVar88 + 0x28);
          *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
          *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
          *(long *)(lVar94 + 0xa8) = lVar88;
          (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                    (*(long **)(lVar94 + 0x48),
                     *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                     *(undefined8 *)(lVar88 + 8));
        }
      }
    }
  }
  if (0 < (int)uVar91) {
    uVar104 = (ulong)uVar91;
    plVar113 = &local_d0;
    do {
      if (*plVar113 != 0) {
        lVar88 = *(long *)(*plVar113 + 0x70);
        if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar94 = *(long *)(lVar88 + 0x28);
          *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
          *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
          *(long *)(lVar94 + 0xa8) = lVar88;
          (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
                    (*(long **)(lVar94 + 0x48),
                     *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
                     *(undefined8 *)(lVar88 + 8));
        }
      }
      uVar104 = uVar104 - 1;
      plVar113 = plVar113 + 1;
    } while (uVar104 != 0);
  }
joined_r0x01077974:
  if (puVar123 == (undefined8 *)0x0) {
  }
  else if ((puVar123 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= puVar123)) {
    iVar81 = (*DAT_01118580)(puVar123);
    DAT_0111a508 = DAT_0111a508 - iVar81;
    if (sqlite3Config != 0) {
      iVar81 = (*DAT_01118580)(puVar123);
      sqlite3Stat = sqlite3Stat - iVar81;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar123);
  }
  else {
    DAT_0111a500 = DAT_0111a500 + -1;
    *puVar123 = pcache1_g._128_8_;
    pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
    pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)pcache1_g._100_4_);
    pcache1_g._128_8_ = puVar123;
  }
LAB_01076348:
  puVar123 = puVar89;
  lVar88 = *(long *)(pcVar114 + 0x70);
  pcVar114[0xc] = '\0';
  if ((*(ushort *)(lVar88 + 0x34) >> 5 & 1) == 0) {
    sqlite3PcacheRelease();
  }
  else {
    lVar94 = *(long *)(lVar88 + 0x28);
    *(int *)(lVar94 + 0x98) = *(int *)(lVar94 + 0x98) + -1;
    *(undefined8 *)(lVar88 + 0x20) = *(undefined8 *)(lVar94 + 0xa8);
    *(long *)(lVar94 + 0xa8) = lVar88;
    (**(code **)(**(long **)(lVar94 + 0x48) + 0x90))
              (*(long **)(lVar94 + 0x48),
               *(long *)(lVar94 + 0xc0) * (ulong)(*(int *)(lVar88 + 0x30) - 1),
               *(undefined8 *)(lVar88 + 8));
  }
  cVar7 = param_1[0x54];
  param_1[0x54] = cVar7 + -1;
  pcVar114 = *(char **)(param_1 + (long)(char)(cVar7 + -1) * 8 + 0x90);
  *(char **)(param_1 + 0x88) = pcVar114;
  if (uVar82 != 0) {
LAB_01078798:
    if (puVar123 != (undefined8 *)0x0) {
      if ((puVar123 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= puVar123)) {
        iVar87 = (*DAT_01118580)(puVar123);
        DAT_0111a508 = DAT_0111a508 - iVar87;
        if (sqlite3Config != 0) {
          iVar87 = (*DAT_01118580)(puVar123);
          sqlite3Stat = sqlite3Stat - iVar87;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar123);
      }
      else {
        DAT_0111a500 = DAT_0111a500 + -1;
        *puVar123 = pcache1_g._128_8_;
        pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
        pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)pcache1_g._100_4_);
        pcache1_g._128_8_ = puVar123;
      }
    }
    return uVar82;
  }
  goto LAB_01076240;
LAB_01077a9c:
  goto LAB_01076a5c;
}

