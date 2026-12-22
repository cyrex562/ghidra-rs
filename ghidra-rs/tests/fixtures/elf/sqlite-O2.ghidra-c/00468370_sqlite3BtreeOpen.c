
uint sqlite3BtreeOpen(long param_1,char *param_2,long param_3,undefined8 *param_4,byte param_5,
                     uint param_6)

{
  undefined1 (*pauVar1) [16];
  long *plVar2;
  long lVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  bool bVar6;
  bool bVar7;
  char cVar8;
  int iVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  long *plVar13;
  long *plVar14;
  long *plVar15;
  code *pcVar16;
  char *pcVar17;
  size_t sVar18;
  void *pvVar19;
  void *pvVar20;
  ulong uVar21;
  long lVar22;
  byte bVar23;
  int iVar24;
  size_t sVar25;
  long lVar26;
  undefined8 *puVar27;
  long in_FS_OFFSET;
  bool bVar28;
  byte bVar29;
  uint local_108;
  char *local_f8;
  uint local_f0;
  size_t local_e8;
  char *local_d0;
  size_t local_c8;
  char *local_c0;
  uint local_b0;
  uint local_ac;
  undefined8 local_a8 [2];
  byte local_98;
  byte local_97;
  byte local_94;
  int local_74;
  int local_68;
  long local_40;
  
  bVar29 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_108 = param_6;
  if (param_2 != (char *)0x0) {
    iVar9 = strcmp(param_2,":memory:");
    if (*param_2 == '\0') {
      if (iVar9 != 0) goto LAB_004683d3;
      goto LAB_004688c0;
    }
    bVar6 = false;
    if (iVar9 == 0) {
LAB_00468418:
      param_5 = param_5 | 2;
      bVar7 = true;
      if ((param_6 & 0x100) != 0) goto LAB_0046842c;
      goto LAB_00468444;
    }
    if ((param_6 & 0x80) != 0) {
      bVar6 = false;
      goto LAB_00468418;
    }
    plVar13 = (long *)sqlite3Malloc(0x48);
    if (plVar13 == (long *)0x0) goto LAB_00468a20;
    *(undefined1 (*) [16])(plVar13 + 5) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar13 + 7) = (undefined1  [16])0x0;
    *plVar13 = param_3;
    plVar13[6] = (long)plVar13;
    *(undefined4 *)(plVar13 + 7) = 1;
    *(undefined1 (*) [16])(plVar13 + 1) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar13 + 3) = (undefined1  [16])0x0;
    bVar7 = false;
    if ((param_6 & 0x20000) == 0) goto LAB_004684a0;
LAB_00468945:
    sVar25 = strlen(param_2);
    iVar9 = ((uint)sVar25 & 0x3fffffff) + 1;
LAB_00468955:
    iVar10 = *(int *)(param_1 + 8) + 1;
    iVar24 = iVar9;
    if (iVar9 <= iVar10) {
      iVar24 = iVar10;
    }
    pcVar17 = (char *)sqlite3Malloc((long)iVar24);
    *(undefined1 *)((long)plVar13 + 0x11) = 1;
    if (pcVar17 == (char *)0x0) {
      sqlite3_free(plVar13);
      goto LAB_00468a20;
    }
    if (bVar7) {
      memcpy(pcVar17,param_2,(long)iVar9);
      plVar14 = sqlite3SharedCacheList;
    }
    else {
      *pcVar17 = '\0';
      uVar11 = (**(code **)(param_1 + 0x40))(param_1,param_2,iVar10,pcVar17);
      plVar14 = sqlite3SharedCacheList;
      if ((uVar11 & 0xfffffdff) != 0) {
        sqlite3_free(pcVar17);
        sqlite3_free(plVar13);
        goto LAB_00468a25;
      }
    }
    for (; plVar14 != (long *)0x0; plVar14 = (long *)plVar14[0xe]) {
      plVar15 = (long *)*plVar14;
      iVar9 = strcmp(pcVar17,(char *)plVar15[0x1a]);
      if ((iVar9 == 0) && (param_1 == *plVar15)) {
        iVar9 = *(int *)(param_3 + 0x28);
        if (iVar9 < 1) goto LAB_00468f1c;
        lVar22 = (long)iVar9 * 0x20 + *(long *)(param_3 + 0x20);
        goto LAB_00468f00;
      }
    }
    sqlite3_free(pcVar17);
    goto LAB_004684a0;
  }
LAB_004683d3:
  if ((*(char *)(param_3 + 0x62) == '\x02') || ((param_6 & 0x80) != 0)) {
LAB_004688c0:
    bVar6 = true;
    goto LAB_00468418;
  }
  bVar7 = false;
  if ((param_6 & 0x100) == 0) {
    plVar13 = (long *)sqlite3Malloc(0x48);
    if (plVar13 == (long *)0x0) goto LAB_00468a20;
    *(undefined1 (*) [16])(plVar13 + 5) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar13 + 7) = (undefined1  [16])0x0;
    *plVar13 = param_3;
    plVar13[6] = (long)plVar13;
    *(undefined4 *)(plVar13 + 7) = 1;
    *(undefined1 (*) [16])(plVar13 + 1) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar13 + 3) = (undefined1  [16])0x0;
  }
  else {
    bVar6 = true;
LAB_0046842c:
    local_108 = param_6 & 0xfffffcff | 0x200;
LAB_00468444:
    plVar13 = (long *)sqlite3Malloc(0x48);
    if (plVar13 == (long *)0x0) {
LAB_00468a20:
      uVar11 = 7;
      goto LAB_00468a25;
    }
    *(undefined1 (*) [16])(plVar13 + 1) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar13 + 3) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar13 + 5) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar13 + 7) = (undefined1  [16])0x0;
    plVar13[6] = (long)plVar13;
    *plVar13 = param_3;
    *(undefined4 *)(plVar13 + 7) = 1;
    if ((!bVar6) && (((!bVar7 || ((local_108 & 0x40) != 0)) && ((local_108 & 0x20000) != 0)))) {
      iVar9 = 1;
      if (param_2 != (char *)0x0) goto LAB_00468945;
      goto LAB_00468955;
    }
  }
LAB_004684a0:
  plVar14 = (long *)sqlite3Malloc(0x98);
  if (plVar14 == (long *)0x0) {
    uVar11 = 7;
  }
  else {
    *plVar14 = 0;
    plVar14[0x12] = 0;
    puVar27 = (undefined8 *)((ulong)(plVar14 + 1) & 0xfffffffffffffff8);
    for (uVar21 = (ulong)(((int)plVar14 -
                          (int)(undefined8 *)((ulong)(plVar14 + 1) & 0xfffffffffffffff8)) + 0x98U >>
                         3); uVar21 != 0; uVar21 = uVar21 - 1) {
      *puVar27 = 0;
      puVar27 = puVar27 + (ulong)bVar29 * -2 + 1;
    }
    local_b0 = 0x1000;
    iVar9 = *(int *)(param_1 + 4);
    iVar10 = iVar9;
    local_d0 = param_2;
    if ((param_5 & 2) == 0) {
      uVar11 = 0;
      if (param_2 == (char *)0x0) {
        bVar6 = false;
        lVar22 = 0x196;
        local_d0 = (char *)0x0;
        local_c0 = (char *)0x0;
        local_f8 = (char *)0x0;
        local_e8 = 1;
        local_c8 = 0;
        goto LAB_0046854c;
      }
      if (*param_2 == '\0') {
        bVar6 = false;
        lVar22 = 0x196;
        local_e8 = 1;
        local_c8 = 0;
        local_c0 = (char *)0x0;
        local_f8 = (char *)0x0;
        goto LAB_0046854c;
      }
      iVar10 = *(int *)(param_1 + 8) + 1;
      local_f8 = (char *)sqlite3Malloc((long)(iVar10 * 2));
      if (local_f8 == (char *)0x0) goto LAB_00468ca2;
      *local_f8 = '\0';
      uVar12 = (**(code **)(param_1 + 0x40))(param_1,param_2,iVar10,local_f8);
      uVar11 = 0;
      if (uVar12 != 0) {
        if (uVar12 == 0x200) {
          uVar11 = 0;
          if ((local_108 & 0x1000000) != 0) {
            uVar11 = 0x60e;
          }
        }
        else {
          uVar11 = uVar12;
        }
      }
      sVar25 = strlen(param_2);
      local_c0 = param_2 + (ulong)((uint)sVar25 & 0x3fffffff) + 1;
      pcVar17 = local_c0;
      if (*local_c0 != '\0') {
        do {
          sVar25 = strlen(pcVar17);
          sVar18 = strlen(pcVar17 + sVar25 + 1);
          pcVar17 = pcVar17 + sVar25 + 1 + sVar18 + 1;
        } while (*pcVar17 != '\0');
      }
      if (uVar11 == 0) {
        sVar25 = strlen(local_f8);
        uVar11 = (uint)sVar25 & 0x3fffffff;
        if ((int)(uVar11 + 7) < *(int *)(param_1 + 8)) {
          local_c8 = (size_t)(int)uVar11;
          lVar22 = local_c8 * 3 + 0x196;
          bVar6 = false;
          local_e8 = (size_t)(((int)pcVar17 + 1) - (int)local_c0);
          iVar10 = *(int *)(param_1 + 4);
          goto LAB_0046854c;
        }
        uVar11 = 0xe;
        sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xe038,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      }
      sqlite3_free(local_f8);
    }
    else {
      if (param_2 == (char *)0x0) {
        local_d0 = (char *)0x0;
        lVar22 = 0x196;
        uVar11 = 0;
        local_c0 = (char *)0x0;
        local_f8 = (char *)0x0;
        local_e8 = 1;
        local_c8 = 0;
        bVar6 = true;
LAB_0046854c:
        iVar24 = 0x50;
        if (0x4f < iVar9) {
          iVar24 = iVar9;
        }
        local_f0 = iVar24 + 7U & 0xfffffff8;
        sVar25 = (long)(int)((iVar24 + 7U & 0xfffffff8) * 2) + lVar22 + local_e8 +
                 (long)(int)(iVar10 + 7U & 0xfffffff8);
        plVar15 = (long *)sqlite3Malloc(sVar25);
        if (plVar15 != (long *)0x0) {
          memset(plVar15,0,sVar25);
          iVar9 = *(int *)(param_1 + 4);
          plVar15[0x23] = (long)(plVar15 + 0x26);
          plVar15[9] = (long)(plVar15 + 0x2f);
          lVar22 = (long)(plVar15 + 0x2f) + (long)(int)(iVar9 + 7U & 0xfffffff8);
          lVar26 = (long)(int)local_f0;
          plVar15[0xb] = lVar22;
          lVar22 = lVar22 + lVar26;
          pvVar20 = (void *)(lVar22 + 0xc + lVar26);
          plVar15[10] = lVar22;
          *(long **)(lVar22 + lVar26) = plVar15;
          plVar15[0x1a] = (long)pvVar20;
          if (uVar11 == 0) {
            plVar15[0x1b] = 0;
            plVar15[0x25] = 0;
          }
          else {
            pvVar19 = memcpy(pvVar20,local_f8,local_c8);
            pvVar19 = (void *)((long)pvVar19 + local_c8 + 1);
            pvVar20 = (void *)((long)pvVar19 + 1);
            if (local_c0 != (char *)0x0) {
              pvVar20 = memcpy(pvVar19,local_c0,local_e8);
              pvVar20 = (void *)(local_e8 + (long)pvVar20);
            }
            plVar15[0x1b] = (long)pvVar20;
            pvVar19 = memcpy(pvVar20,local_f8,local_c8);
            pvVar20 = (void *)((long)pvVar19 + local_c8 + 9);
            *(undefined8 *)((long)pvVar19 + local_c8) = 0x6c616e72756f6a2d;
            plVar15[0x25] = (long)pvVar20;
            pvVar20 = memcpy(pvVar20,local_f8,local_c8);
            *(undefined4 *)((long)pvVar20 + local_c8) = 0x6c61772d;
            if (local_f8 != (char *)0x0) {
              sqlite3_free(local_f8);
            }
          }
          *plVar15 = param_1;
          *(uint *)((long)plVar15 + 0xb4) = local_108;
          if ((local_d0 == (char *)0x0) || (*local_d0 == '\0')) {
            local_108._0_1_ = (byte)local_108 & 1;
            bVar23 = 0;
LAB_004686f0:
            *(undefined1 *)((long)plVar15 + 0x11) = 1;
            bVar28 = true;
            *(undefined2 *)((long)plVar15 + 0x15) = 0x401;
LAB_00468706:
            uVar11 = sqlite3PagerSetPagesize(plVar15,&local_b0,0xffffffff);
            if (uVar11 == 0) {
              pcVar16 = pagerStress;
              pauVar1 = (undefined1 (*) [16])plVar15[0x23];
              if (bVar6) {
                pcVar16 = (code *)0x0;
              }
              pauVar1[2] = (undefined1  [16])0x0;
              pauVar1[1] = (undefined1  [16])0x0;
              pauVar1[2][0xc] = bVar6 ^ 1;
              *pauVar1 = (undefined1  [16])0x0;
              *(undefined8 *)pauVar1[4] = 0;
              pauVar1[2][0xd] = 2;
              *(code **)pauVar1[3] = pcVar16;
              *(long **)(pauVar1[3] + 8) = plVar15;
              *(undefined8 *)(pauVar1[1] + 0xc) = 0x100000064;
              *(undefined8 *)(pauVar1[2] + 4) = 0x8800000001;
              iVar9 = sqlite3PcacheSetPageSize(pauVar1,local_b0);
              if (iVar9 == 0) {
                *(bool *)(plVar15 + 2) = bVar28;
                *(undefined4 *)((long)plVar15 + 0xbc) = 0x3fffffff;
                *(bool *)((long)plVar15 + 0x13) = bVar6;
                *(bool *)(plVar15 + 1) = bVar28;
                *(byte *)((long)plVar15 + 10) = ~param_5 & 1;
                *(bool *)((long)plVar15 + 0x17) = bVar28;
                *(byte *)((long)plVar15 + 0x12) = (byte)local_108;
                *(bool *)((long)plVar15 + 0xb) = bVar28;
                if (!bVar28) {
                  *(undefined4 *)((long)plVar15 + 0xc) = 0xa020001;
                }
                plVar15[0x19] = -1;
                *(undefined2 *)(plVar15 + 0x16) = 0x88;
                setSectorSize(plVar15);
                if ((~param_5 & 1) == 0) {
                  *(undefined1 *)((long)plVar15 + 9) = 2;
                }
                else if (bVar6 || bVar23 != 0) {
                  *(undefined1 *)((long)plVar15 + 9) = 4;
                }
                plVar15[0x20] = (long)pageReinit;
                pcVar16 = getPageError;
                if (((int)plVar15[6] == 0) &&
                   (pcVar16 = getPageMMap, *(char *)((long)plVar15 + 0x1b) == '\0')) {
                  pcVar16 = getPageNormal;
                }
                plVar15[0x21] = (long)pcVar16;
                *plVar14 = (long)plVar15;
                plVar15[0x14] = *(long *)(param_3 + 0x40);
                pagerFixMaplimit(plVar15);
                lVar22 = *plVar14;
                puVar27 = local_a8;
                for (lVar26 = 0xc; lVar26 != 0; lVar26 = lVar26 + -1) {
                  *puVar27 = 0;
                  puVar27 = puVar27 + (ulong)bVar29 * -2 + 1;
                }
                *(undefined4 *)puVar27 = 0;
                lVar26 = **(long **)(lVar22 + 0x48);
                if (((lVar26 == 0) ||
                    (uVar11 = (**(code **)(lVar26 + 0x10))(*(long **)(lVar22 + 0x48),local_a8,100,0)
                    , uVar11 == 0x20a)) || (uVar11 == 0)) {
                  lVar22 = *plVar14;
                  *(byte *)(plVar14 + 4) = param_5;
                  plVar15 = *(long **)(lVar22 + 0x48);
                  plVar14[1] = param_3;
                  *(code **)(lVar22 + 0xe0) = btreeInvokeBusyHandler;
                  *(long **)(lVar22 + 0xe8) = plVar14;
                  lVar26 = *plVar15;
                  if (lVar26 != 0) {
                    (**(code **)(lVar26 + 0x50))(plVar15,0xf,lVar22 + 0xe0);
                  }
                  lVar22 = *plVar14;
                  plVar13[1] = (long)plVar14;
                  *(undefined1 (*) [16])(plVar14 + 2) = (undefined1  [16])0x0;
                  if (*(char *)(lVar22 + 0x12) != '\0') {
                    *(ushort *)(plVar14 + 5) = *(ushort *)(plVar14 + 5) | 1;
                  }
                  uVar11 = (uint)local_98 << 8 | (uint)local_97 << 0x10;
                  *(uint *)((long)plVar14 + 0x34) = uVar11;
                  if ((uVar11 - 0x200 < 0xfe01) && ((uVar11 - 1 & uVar11) == 0)) {
                    *(ushort *)(plVar14 + 5) = *(ushort *)(plVar14 + 5) | 2;
                    *(bool *)((long)plVar14 + 0x21) = local_74 != 0;
                    uVar12 = (uint)local_94;
                    *(bool *)((long)plVar14 + 0x22) = local_68 != 0;
                  }
                  else {
                    *(undefined4 *)((long)plVar14 + 0x34) = 0;
                    if ((param_2 != (char *)0x0) && (!bVar7)) {
                      *(undefined2 *)((long)plVar14 + 0x21) = 0;
                    }
                    uVar12 = 0;
                  }
                  uVar11 = sqlite3PagerSetPagesize(lVar22,(long)plVar14 + 0x34,uVar12);
                  if (uVar11 == 0) {
                    *(undefined4 *)(plVar14 + 0xd) = 1;
                    *(uint *)(plVar14 + 7) = *(int *)((long)plVar14 + 0x34) - uVar12;
                    if (*(char *)((long)plVar13 + 0x11) != '\0') {
                      plVar15 = plVar14;
                      plVar14[0xe] = (long)sqlite3SharedCacheList;
                      sqlite3SharedCacheList = plVar15;
                      goto LAB_00468f33;
                    }
                    goto LAB_00468f68;
                  }
                }
                goto LAB_0046889f;
              }
              uVar11 = 7;
            }
          }
          else {
            local_ac = 0;
            uVar11 = (**(code **)(param_1 + 0x28))
                               (param_1,plVar15[0x1a],plVar15[9],local_108 & 0x1087f7f,&local_ac);
            bVar23 = (byte)local_ac >> 7;
            *(byte *)((long)plVar15 + 0x14) = bVar23;
            if (uVar11 == 0) {
              uVar12 = local_ac & 1;
              local_108._0_1_ = (byte)uVar12;
              uVar11 = 0;
              if (*(long *)plVar15[9] != 0) {
                uVar11 = (**(code **)(*(long *)plVar15[9] + 0x60))();
                uVar11 = uVar11 & 0x2000;
              }
              if (uVar12 == 0) {
                setSectorSize(plVar15);
                uVar12 = *(uint *)(plVar15 + 0x17);
                if (0x1000 < uVar12) {
                  if (0x2000 < uVar12) {
                    uVar12 = 0x2000;
                  }
                  local_b0 = uVar12;
                }
              }
              lVar22 = plVar15[0x1a];
              lVar26 = sqlite3_uri_parameter(lVar22,"nolock");
              bVar28 = false;
              if (lVar26 != 0) {
                cVar8 = getSafetyLevel(lVar26,1,0);
                bVar28 = cVar8 != '\0';
              }
              *(bool *)((long)plVar15 + 0x11) = bVar28;
              if ((uVar11 != 0) ||
                 ((lVar22 = sqlite3_uri_parameter(lVar22,"immutable"), lVar22 != 0 &&
                  (cVar8 = getSafetyLevel(lVar22,1,0), cVar8 != '\0')))) {
                local_108._0_1_ = 1;
                goto LAB_004686f0;
              }
              bVar28 = false;
              goto LAB_00468706;
            }
          }
          plVar2 = (long *)plVar15[9];
          if (*plVar2 != 0) {
            (**(code **)(*plVar2 + 8))(plVar2);
            *plVar2 = 0;
          }
          pcache1Free(plVar15[0x22]);
          sqlite3_free(plVar15);
          goto LAB_0046889f;
        }
        if (local_f8 != (char *)0x0) {
          sqlite3_free(local_f8);
        }
      }
      else {
        if (*param_2 == '\0') {
          lVar22 = 0x196;
          uVar11 = 0;
          local_e8 = 1;
          local_c8 = 0;
          bVar6 = true;
          local_c0 = (char *)0x0;
          local_f8 = (char *)0x0;
          goto LAB_0046854c;
        }
        local_f8 = (char *)sqlite3DbStrDup(0);
        if (local_f8 != (char *)0x0) {
          sVar25 = strlen(local_f8);
          bVar6 = true;
          local_e8 = 1;
          local_c8 = (size_t)((uint)sVar25 & 0x3fffffff);
          uVar11 = (uint)sVar25 & 0x3fffffff;
          local_d0 = (char *)0x0;
          lVar22 = local_c8 * 3 + 0x196;
          local_c0 = (char *)0x0;
          iVar10 = *(int *)(param_1 + 4);
          goto LAB_0046854c;
        }
      }
LAB_00468ca2:
      uVar11 = 7;
    }
LAB_0046889f:
    if (*plVar14 != 0) {
      sqlite3PagerClose_isra_0(*plVar14,0);
    }
  }
  sqlite3_free(plVar14);
  sqlite3_free(plVar13);
  *param_4 = 0;
  goto LAB_00468a25;
  while (lVar22 = lVar22 + -0x20,
        lVar22 != (long)iVar9 * 0x20 + -0x20 + *(long *)(param_3 + 0x20) +
                  (ulong)(iVar9 - 1) * -0x20) {
LAB_00468f00:
    if ((*(long *)(lVar22 + -0x18) != 0) && (*(long **)(*(long *)(lVar22 + -0x18) + 8) == plVar14))
    {
      uVar11 = 0x13;
      sqlite3_free(pcVar17);
      sqlite3_free(plVar13);
      goto LAB_00468a25;
    }
  }
LAB_00468f1c:
  plVar13[1] = (long)plVar14;
  *(int *)(plVar14 + 0xd) = (int)plVar14[0xd] + 1;
  sqlite3_free(pcVar17);
  if (*(char *)((long)plVar13 + 0x11) != '\0') {
LAB_00468f33:
    if (0 < *(int *)(param_3 + 0x28)) {
      lVar26 = *(long *)(param_3 + 0x20);
      lVar22 = (long)*(int *)(param_3 + 0x28) * 0x20 + lVar26;
      do {
        lVar3 = *(long *)(lVar26 + 8);
        if ((lVar3 != 0) && (*(char *)(lVar3 + 0x11) != '\0')) goto LAB_00468fb0;
        lVar26 = lVar26 + 0x20;
      } while (lVar26 != lVar22);
    }
  }
LAB_00468f68:
  plVar15 = (long *)plVar13[1];
  goto LAB_00468f6c;
LAB_00468fb0:
  do {
    lVar22 = lVar3;
    lVar3 = *(long *)(lVar22 + 0x28);
  } while (*(long *)(lVar22 + 0x28) != 0);
  plVar15 = (long *)plVar13[1];
  if (plVar15 < *(long **)(lVar22 + 8)) {
    plVar13[4] = lVar22;
    plVar13[5] = 0;
    *(long **)(lVar22 + 0x28) = plVar13;
  }
  else {
    do {
      lVar26 = lVar22;
      lVar22 = *(long *)(lVar26 + 0x20);
      if (lVar22 == 0) {
        plVar13[4] = 0;
        plVar13[5] = lVar26;
        goto LAB_004690c2;
      }
    } while (*(long **)(lVar22 + 8) < plVar15);
    plVar13[4] = lVar22;
    plVar13[5] = lVar26;
    *(long **)(lVar22 + 0x28) = plVar13;
LAB_004690c2:
    *(long **)(lVar26 + 0x20) = plVar13;
  }
LAB_00468f6c:
  lVar22 = *plVar13;
  *param_4 = plVar13;
  plVar15[1] = lVar22;
  if (plVar15[9] == 0) {
    lVar22 = *(long *)(*plVar15 + 0x118);
    *(undefined4 *)(lVar22 + 0x1c) = 0xfffff830;
    auVar4 = SEXT816((long)(*(int *)(lVar22 + 0x28) + *(int *)(lVar22 + 0x24)));
    auVar5._8_8_ = 0;
    auVar5._0_8_ = SUB168(SEXT816(0x1f4000),8);
    auVar5 = auVar5 << 0x40 | ZEXT816(0x1f4000);
    (*DAT_004d9230)(*(undefined8 *)(lVar22 + 0x40),SUB164(auVar5 / auVar4,0),
                    SUB168(auVar5 % auVar4,0));
  }
  lVar22 = **(long **)(*plVar14 + 0x48);
  if (lVar22 != 0) {
    (**(code **)(lVar22 + 0x50))(*(long **)(*plVar14 + 0x48),0x1e,plVar14 + 1);
  }
  uVar11 = 0;
LAB_00468a25:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar11;
}

