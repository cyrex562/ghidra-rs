
uint sqlite3BtreeOpen(long param_1,c_char *param_2,long param_3,undefined8 *param_4,uint param_5,
                     uint param_6)

{
  c_char *pcVar1;
  c_char cVar2;
  bool bVar3;
  bool bVar4;
  char cVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  long *plVar10;
  long *plVar11;
  usize uVar12;
  ____u8 puVar13;
  usize uVar14;
  usize uVar15;
  c_char *s;
  long lVar16;
  uint *puVar17;
  undefined4 uVar18;
  ulong uVar19;
  long *plVar20;
  int iVar21;
  code *pcVar22;
  long lVar23;
  int *piVar24;
  long *plVar25;
  long *plVar26;
  byte bVar27;
  uint uVar28;
  uint uVar29;
  ____u8 puVar30;
  long *plVar31;
  undefined8 uVar32;
  c_char *s_00;
  ulong uVar33;
  ____u8 puVar34;
  undefined8 *puVar35;
  u8 uVar36;
  uint uVar37;
  u8 local_110;
  c_char *local_100;
  ____const_u8 local_f8;
  uint local_d4;
  ulong local_d0;
  undefined8 uStack_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  undefined4 local_70;
  uint local_6c [3];
  
  if (param_2 == (c_char *)0x0) {
LAB_0104ece8:
    uVar37 = 1;
    uVar28 = uVar37;
    if (*(char *)(param_3 + 0x62) == '\x02') {
      uVar29 = 2;
      uVar28 = 1;
    }
    else {
LAB_0104ed04:
      uVar37 = param_6 >> 7 & 1;
      uVar29 = (param_6 & 0x80) >> 6;
    }
  }
  else {
    cVar2 = *param_2;
    uVar28 = (uint)(cVar2 == 0);
    iVar6 = strcmp((char *)param_2,":memory:");
    if (iVar6 != 0) {
      if (cVar2 == 0) goto LAB_0104ece8;
      uVar28 = 0;
      goto LAB_0104ed04;
    }
    uVar29 = 2;
    uVar37 = 1;
  }
  local_d4 = param_6 & 0xfffffcff | 0x200;
  if (((uVar37 | uVar28) & (param_6 & 0x100) >> 8) == 0) {
    local_d4 = param_6;
  }
  plVar10 = (long *)sqlite3Malloc(0x48);
  if (plVar10 == (long *)0x0) {
    return 7;
  }
  *plVar10 = param_3;
  plVar10[6] = 0;
  plVar10[5] = 0;
  plVar10[8] = 0;
  plVar10[7] = 0;
  plVar10[4] = 0;
  plVar10[3] = 0;
  plVar10[2] = 0;
  plVar10[1] = 0;
  plVar10[6] = (long)plVar10;
  *(undefined4 *)(plVar10 + 7) = 1;
  if (uVar28 == 0) {
    uVar28 = 0;
    if ((local_d4 & 0x40) == 0) {
      uVar28 = uVar37;
    }
    if ((uVar28 == 0) && ((local_d4 >> 0x11 & 1) != 0)) {
      if (param_2 == (c_char *)0x0) {
        uVar28 = 1;
      }
      else {
        uVar12 = strlen(param_2);
        uVar28 = ((uint)uVar12 & 0x3fffffff) + 1;
      }
      iVar6 = *(int *)(param_1 + 8) + 1;
      uVar7 = uVar28;
      if ((int)uVar28 < iVar6) {
        uVar7 = *(int *)(param_1 + 8) + 1;
      }
      puVar13 = (____u8)sqlite3Malloc(uVar7);
      *(undefined1 *)((long)plVar10 + 0x11) = 1;
      if (puVar13 == (____u8)0x0) {
        if (sqlite3Config != 0) {
          iVar6 = (*DAT_01118580)(plVar10);
          sqlite3Stat = sqlite3Stat - iVar6;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(plVar10);
        return 7;
      }
      if (uVar37 == 0) {
        *puVar13 = 0;
        uVar28 = (**(code **)(param_1 + 0x40))(param_1,param_2,iVar6,puVar13);
        plVar11 = sqlite3SharedCacheList;
        if ((uVar28 & 0xfffffdff) != 0) {
          sqlite3_free(puVar13);
          sqlite3_free(plVar10);
          return uVar28;
        }
      }
      else {
        memcpyFast(puVar13,param_2,(ulong)uVar28);
        plVar11 = sqlite3SharedCacheList;
      }
joined_r0x0104f0bc:
      if (plVar11 != (long *)0x0) {
        plVar31 = (long *)*plVar11;
        iVar6 = strcmp((char *)puVar13,(char *)plVar31[0x1a]);
        if ((iVar6 != 0) || (*plVar31 != param_1)) goto LAB_0104f0c8;
        uVar28 = *(uint *)(param_3 + 0x28);
        if (0 < (int)uVar28) {
          uVar19 = (ulong)uVar28 + 1;
          plVar31 = (long *)(*(long *)(param_3 + 0x20) + (ulong)uVar28 * 0x20 + -0x18);
          do {
            if ((*plVar31 != 0) && (*(long **)(*plVar31 + 8) == plVar11)) {
              sqlite3_free(puVar13);
              sqlite3_free(plVar10);
              return 0x13;
            }
            uVar19 = uVar19 - 1;
            plVar31 = plVar31 + -4;
          } while (1 < uVar19);
        }
        plVar10[1] = (long)plVar11;
        *(int *)(plVar11 + 0xd) = (int)plVar11[0xd] + 1;
      }
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(puVar13);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar13);
      if (plVar11 == (long *)0x0) goto LAB_0104ed74;
      if (*(char *)((long)plVar10 + 0x11) == '\0') goto LAB_0104fc80;
      goto LAB_0104f85c;
    }
  }
LAB_0104ed74:
  plVar11 = (long *)sqlite3Malloc(0x98);
  if (plVar11 == (long *)0x0) {
    uVar28 = 7;
    goto LAB_0104f6fc;
  }
  plVar11[0x12] = 0;
  plVar11[3] = 0;
  plVar11[2] = 0;
  plVar11[5] = 0;
  plVar11[4] = 0;
  plVar11[7] = 0;
  plVar11[6] = 0;
  plVar11[9] = 0;
  plVar11[8] = 0;
  plVar11[0xb] = 0;
  plVar11[10] = 0;
  plVar11[0xd] = 0;
  plVar11[0xc] = 0;
  plVar11[0xf] = 0;
  plVar11[0xe] = 0;
  plVar11[0x11] = 0;
  plVar11[0x10] = 0;
  plVar11[1] = 0;
  *plVar11 = 0;
  iVar6 = *(int *)(param_1 + 4);
  local_d0 = CONCAT44(local_d0._4_4_,0x1000);
  *plVar11 = 0;
  if (iVar6 < 0x51) {
    iVar6 = 0x50;
  }
  if (uVar29 == 0 && (param_5 & 2) == 0) {
    if (param_2 == (c_char *)0x0) {
      iVar21 = 1;
      local_100 = (c_char *)0x0;
      puVar13 = (____const_u8)0x0;
      uVar19 = 0;
      local_110 = 0;
      local_f8 = (____const_u8)0x0;
      bVar3 = true;
LAB_0104f184:
      uVar12 = (usize)iVar21;
      uVar33 = (ulong)(iVar6 + 7) & 0x7ffffff8;
      lVar16 = uVar19 * 3 + (ulong)((int)uVar33 * 2 + 0x196) +
               ((long)*(int *)(param_1 + 4) + 7U & 0xfffffffffffffff8);
      s = (c_char *)sqlite3Malloc(lVar16 + uVar12);
      if (s == (____u8)0x0) {
        if (puVar13 == (____const_u8)0x0) {
          uVar28 = 7;
        }
        else {
          if (sqlite3Config != 0) {
            iVar6 = (*DAT_01118580)(puVar13);
            sqlite3Stat = sqlite3Stat - iVar6;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar13);
          uVar28 = 7;
        }
        goto LAB_0104f6a0;
      }
      fastMemset(s,0,lVar16 + uVar12);
      puVar34 = s + 0x178;
      *(c_char **)(s + 0x118) = s + 0x130;
      *(____u8 *)(s + 0x48) = puVar34;
      puVar34 = puVar34 + ((long)*(int *)(param_1 + 4) + 7U & 0xfffffffffffffff8);
      puVar30 = puVar34 + uVar33;
      *(____u8 *)(s + 0x50) = puVar30;
      *(____u8 *)(s + 0x58) = puVar34;
      puVar34 = puVar30 + uVar33 + 0xc;
      *(c_char **)(puVar30 + uVar33) = s;
      *(____u8 *)(s + 0xd0) = puVar34;
      if ((int)uVar19 == 0) {
        s[0xd8] = 0;
        s[0xd9] = 0;
        s[0xda] = 0;
        s[0xdb] = 0;
        s[0xdc] = 0;
        s[0xdd] = 0;
        s[0xde] = 0;
        s[0xdf] = 0;
        s[0x128] = 0;
        s[0x129] = 0;
        s[0x12a] = 0;
        s[299] = 0;
        s[300] = 0;
        s[0x12d] = 0;
        s[0x12e] = 0;
        s[0x12f] = 0;
      }
      else {
        memcpyFast(puVar34,puVar13,uVar19);
        if (local_f8 == (____const_u8)0x0) {
          puVar34 = puVar34 + uVar19 + 2;
        }
        else {
          memcpyFast(puVar34 + uVar19 + 1,local_f8,uVar12);
          puVar34 = puVar34 + uVar19 + 1 + uVar12;
        }
        *(____u8 *)(s + 0xd8) = puVar34;
        memcpyFast(puVar34,puVar13,uVar19);
        puVar34 = puVar34 + uVar19;
        puVar30 = puVar34 + 9;
        puVar34[0] = 0x2d;
        puVar34[1] = 0x6a;
        puVar34[2] = 0x6f;
        puVar34[3] = 0x75;
        puVar34[4] = 0x72;
        puVar34[5] = 0x6e;
        puVar34[6] = 0x61;
        puVar34[7] = 0x6c;
        *(____u8 *)(s + 0x128) = puVar30;
        memcpyFast(puVar30,puVar13,uVar19);
        puVar30 = puVar30 + uVar19;
        puVar30[0] = 0x2d;
        puVar30[1] = 0x77;
        puVar30[2] = 0x61;
        puVar30[3] = 0x6c;
        if (puVar13 != (____const_u8)0x0) {
          if (sqlite3Config != 0) {
            iVar6 = (*DAT_01118580)(puVar13);
            sqlite3Stat = sqlite3Stat - iVar6;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar13);
        }
      }
      *(long *)s = param_1;
      *(uint *)(s + 0xb4) = local_d4;
      if ((bVar3) || (*local_100 == 0)) {
        uVar7 = 0;
LAB_0104f3b8:
        uVar36 = 1;
        bVar3 = false;
        s[0x15] = 1;
        s[0x16] = 4;
        s[0x11] = 1;
        bVar27 = (byte)local_d4 & 1;
LAB_0104f3d4:
        uVar28 = sqlite3PagerSetPagesize(s,&local_d0,0xffffffff);
        if (uVar28 == 0) {
          puVar35 = *(undefined8 **)(s + 0x118);
          uVar28 = uVar29 | param_5 & 2;
          uVar18 = (undefined4)local_d0;
          pcVar22 = (code *)0x0;
          if (uVar28 == 0) {
            pcVar22 = pagerStress;
          }
          puVar35[1] = 0;
          *puVar35 = 0;
          puVar35[3] = 0;
          puVar35[2] = 0;
          puVar35[5] = 0;
          puVar35[4] = 0;
          puVar35[7] = 0;
          puVar35[6] = 0;
          *(undefined1 *)((long)puVar35 + 0x2d) = 2;
          *(byte *)((long)puVar35 + 0x2c) = (byte)(uVar28 >> 1) ^ 1;
          puVar35[6] = pcVar22;
          puVar35[7] = s;
          puVar35[8] = 0;
          *(undefined8 *)((long)puVar35 + 0x24) = 0x8800000001;
          *(undefined8 *)((long)puVar35 + 0x1c) = 0x100000064;
          lVar16 = (*DAT_01118610)(local_d0 & 0xffffffff,0xd0);
          if (lVar16 != 0) {
            uVar28 = *(uint *)((long)puVar35 + 0x1c);
            uVar19 = (ulong)uVar28;
            if ((int)uVar28 < 0) {
              lVar23 = (long)*(int *)(puVar35 + 5) + (long)*(int *)((long)puVar35 + 0x24);
              uVar19 = 0;
              if (lVar23 != 0) {
                uVar19 = ((long)(int)uVar28 * -0x400) / lVar23;
              }
              if (999999999 < (long)uVar19) {
                uVar19 = 1000000000;
              }
            }
            (*DAT_01118618)(lVar16,uVar19);
            if (puVar35[8] != 0) {
              (*DAT_01118648)();
            }
            puVar35[8] = lVar16;
            *(undefined4 *)((long)puVar35 + 0x24) = uVar18;
            s[10] = (byte)(param_5 & 1) ^ 1;
            s[0xbc] = 0xff;
            s[0xbd] = 0xff;
            s[0xbe] = 0xff;
            s[0xbf] = 0x3f;
            s[0x10] = uVar36;
            s[0x13] = local_110;
            s[8] = uVar36;
            s[0x17] = uVar36;
            s[0x12] = bVar27;
            s[0xb] = uVar36;
            if (bVar3) {
              s[0xb0] = 0x88;
              s[0xb1] = 0;
              s[200] = 0xff;
              s[0xc9] = 0xff;
              s[0xca] = 0xff;
              s[0xcb] = 0xff;
              s[0xcc] = 0xff;
              s[0xcd] = 0xff;
              s[0xce] = 0xff;
              s[0xcf] = 0xff;
              s[0xc] = 1;
              s[0xd] = 0;
              s[0xe] = 2;
              s[0xf] = 10;
              uVar28 = (**(code **)(**(long **)(s + 0x48) + 0x60))();
              if ((uVar28 >> 0xc & 1) == 0) {
                if (*(code **)(**(long **)(s + 0x48) + 0x58) == (code *)0x0) {
                  uVar28 = 0x1000;
                }
                else {
                  uVar8 = (**(code **)(**(long **)(s + 0x48) + 0x58))();
                  uVar9 = uVar8;
                  if (0xffff < uVar8) {
                    uVar9 = 0x10000;
                  }
                  uVar28 = 0x200;
                  if (0x1f < (int)uVar8) {
                    uVar28 = uVar9;
                  }
                }
              }
              else {
                uVar28 = 0x200;
              }
            }
            else {
              s[0xb0] = 0x88;
              s[0xb1] = 0;
              uVar28 = 0x200;
              s[200] = 0xff;
              s[0xc9] = 0xff;
              s[0xca] = 0xff;
              s[0xcb] = 0xff;
              s[0xcc] = 0xff;
              s[0xcd] = 0xff;
              s[0xce] = 0xff;
              s[0xcf] = 0xff;
            }
            *(uint *)(s + 0xb8) = uVar28;
            if ((param_5 & 1) == 0) {
              if ((uVar29 != 0 || (param_5 & 2) != 0) || uVar7 != 0) {
                uVar36 = 4;
                goto LAB_0104fa10;
              }
            }
            else {
              uVar36 = 2;
LAB_0104fa10:
              s[9] = uVar36;
            }
            iVar6 = *(int *)(s + 0x30);
            *(code **)(s + 0x100) = pageReinit;
            if (iVar6 == 0) {
              if (s[0x1b] == 0) {
                pcVar22 = getPageNormal;
              }
              else {
                pcVar22 = getPageMMap;
              }
            }
            else {
              pcVar22 = getPageError;
            }
            *(code **)(s + 0x108) = pcVar22;
            *plVar11 = (long)s;
            local_d0 = *(ulong *)(param_3 + 0x40);
            *(ulong *)(s + 0xa0) = local_d0;
            piVar24 = (int *)**(undefined8 **)(s + 0x48);
            if ((piVar24 != (int *)0x0) && (2 < *piVar24)) {
              pcVar22 = getPageMMap;
              if ((long)local_d0 < 1) {
                pcVar22 = getPageNormal;
              }
              s[0x1b] = 0 < (long)local_d0;
              if (iVar6 != 0) {
                pcVar22 = getPageError;
              }
              *(code **)(s + 0x108) = pcVar22;
              (**(code **)(piVar24 + 0x14))(*(undefined8 **)(s + 0x48),0x12,&local_d0);
              s = (c_char *)*plVar11;
            }
            local_70 = 0;
            uStack_c8 = 0;
            local_d0 = 0;
            uStack_b8 = 0;
            local_c0 = 0;
            uStack_a8 = 0;
            local_b0 = 0;
            uStack_98 = 0;
            uStack_a0 = 0;
            uStack_88 = 0;
            local_90 = 0;
            uStack_78 = 0;
            uStack_80 = 0;
            lVar16 = **(long **)(s + 0x48);
            if (((lVar16 == 0) ||
                (uVar28 = (**(code **)(lVar16 + 0x10))(*(long **)(s + 0x48),&local_d0,100,0),
                uVar28 == 0x20a)) || (uVar28 == 0)) {
              lVar16 = *plVar11;
              plVar11[1] = param_3;
              *(byte *)(plVar11 + 4) = (byte)uVar29 | (byte)param_5;
              *(code **)(lVar16 + 0xe0) = btreeInvokeBusyHandler;
              *(long **)(lVar16 + 0xe8) = plVar11;
              lVar23 = **(long **)(lVar16 + 0x48);
              if (lVar23 != 0) {
                (**(code **)(lVar23 + 0x50))(*(long **)(lVar16 + 0x48),0xf);
                lVar16 = *plVar11;
              }
              plVar10[1] = (long)plVar11;
              plVar11[2] = 0;
              plVar11[3] = 0;
              if (*(char *)(lVar16 + 0x12) != '\0') {
                *(ushort *)(plVar11 + 5) = *(ushort *)(plVar11 + 5) | 1;
              }
              uVar28 = (uint)(byte)local_c0 << 8 | (uint)local_c0._1_1_ << 0x10;
              puVar17 = (uint *)((long)plVar11 + 0x34);
              *puVar17 = uVar28;
              if ((uVar28 - 0x10001 < 0xffff01ff) || ((uVar28 + 0x1ffff & uVar28) != 0)) {
                uVar29 = 0;
                if (param_2 == (c_char *)0x0) {
                  uVar37 = 1;
                }
                *puVar17 = 0;
                if (uVar37 == 0) {
                  uVar29 = 0;
                  *(undefined2 *)((long)plVar11 + 0x21) = 0;
                }
              }
              else {
                uVar29 = (uint)local_c0._4_1_;
                *(ushort *)(plVar11 + 5) = *(ushort *)(plVar11 + 5) | 2;
                uVar28 = (uint)CONCAT12((char)((ulong)uStack_a0 >> 0x28),
                                        (ushort)(byte)((ulong)uStack_a0 >> 0x20));
                uVar28 = uVar28 | (uint)(CONCAT16((char)((ulong)uStack_a0 >> 0x38),
                                                  (uint6)CONCAT14((char)((ulong)uStack_a0 >> 0x30),
                                                                  uVar28)) >> 0x20);
                *(bool *)((long)plVar11 + 0x21) = (uVar28 & 0xff) != 0 || uVar28 >> 0x10 != 0;
                uVar28 = (uint)CONCAT12((char)((ulong)local_90 >> 8),(ushort)(byte)local_90);
                uVar28 = uVar28 | (uint)(CONCAT16((char)((ulong)local_90 >> 0x18),
                                                  (uint6)CONCAT14((char)((ulong)local_90 >> 0x10),
                                                                  uVar28)) >> 0x20);
                *(bool *)((long)plVar11 + 0x22) = (uVar28 & 0xff) != 0 || uVar28 >> 0x10 != 0;
              }
              uVar28 = sqlite3PagerSetPagesize(lVar16,puVar17,uVar29);
              if (uVar28 == 0) {
                *(undefined4 *)(plVar11 + 0xd) = 1;
                *(uint *)(plVar11 + 7) = *(int *)((long)plVar11 + 0x34) - uVar29;
                if (*(char *)((long)plVar10 + 0x11) != '\0') {
                  plVar31 = plVar11;
                  plVar11[0xe] = (long)sqlite3SharedCacheList;
                  sqlite3SharedCacheList = plVar31;
LAB_0104f85c:
                  uVar19 = (ulong)*(uint *)(param_3 + 0x28);
                  if (0 < (int)*(uint *)(param_3 + 0x28)) {
                    puVar35 = (undefined8 *)(*(long *)(param_3 + 0x20) + 8);
                    do {
                      plVar31 = (long *)*puVar35;
                      if ((plVar31 != (long *)0x0) && (*(char *)((long)plVar31 + 0x11) != '\0'))
                      goto LAB_0104f88c;
                      uVar19 = uVar19 - 1;
                      puVar35 = puVar35 + 4;
                    } while (uVar19 != 0);
                  }
                }
LAB_0104fc80:
                *param_4 = plVar10;
                plVar31 = (long *)plVar10[1];
                plVar31[1] = *plVar10;
                if (plVar31[9] == 0) {
                  lVar16 = *(long *)(*plVar31 + 0x118);
                  iVar6 = *(int *)(lVar16 + 0x28) + *(int *)(lVar16 + 0x24);
                  iVar21 = 0;
                  if (iVar6 != 0) {
                    iVar21 = 0x1f4000 / iVar6;
                  }
                  *(undefined4 *)(lVar16 + 0x1c) = 0xfffff830;
                  (*DAT_01118618)(*(undefined8 *)(lVar16 + 0x40),iVar21);
                }
                lVar16 = **(long **)(*plVar11 + 0x48);
                if (lVar16 != 0) {
                  (**(code **)(lVar16 + 0x50))(*(long **)(*plVar11 + 0x48),0x1e,plVar11 + 1);
                }
                return 0;
              }
            }
            goto LAB_0104f6a0;
          }
          uVar28 = 7;
        }
      }
      else {
        local_6c[0] = 0;
        uVar28 = (**(code **)(param_1 + 0x28))
                           (param_1,*(undefined8 *)(s + 0xd0),*(undefined8 *)(s + 0x48),
                            local_d4 & 0x1087f7f,local_6c);
        uVar7 = local_6c[0] >> 7 & 1;
        s[0x14] = (u8)uVar7;
        if (uVar28 == 0) {
          uVar28 = local_6c[0] & 1;
          bVar27 = (byte)uVar28;
          if (**(long **)(s + 0x48) == 0) {
            bVar3 = true;
          }
          else {
            uVar19 = (**(code **)(**(long **)(s + 0x48) + 0x60))();
            bVar3 = (uVar19 & 0x2000) == 0;
          }
          if (uVar28 == 0) {
            if ((s[0x10] == 0) &&
               (uVar28 = (**(code **)(**(long **)(s + 0x48) + 0x60))(), (uVar28 >> 0xc & 1) == 0)) {
              if (*(code **)(**(long **)(s + 0x48) + 0x58) != (code *)0x0) {
                uVar9 = (**(code **)(**(long **)(s + 0x48) + 0x58))();
                uVar28 = uVar9;
                if (0xffff < uVar9) {
                  uVar28 = 0x10000;
                }
                if (0x1f < (int)uVar9) {
                  *(uint *)(s + 0xb8) = uVar28;
                  if (0x1000 < uVar9) {
                    if (0x2000 < uVar9) {
                      uVar28 = 0x2000;
                    }
                    local_d0 = CONCAT44(local_d0._4_4_,uVar28);
                  }
                  goto LAB_0104f92c;
                }
                goto LAB_0104f924;
              }
              uVar18 = 0x1000;
            }
            else {
LAB_0104f924:
              uVar18 = 0x200;
            }
            *(undefined4 *)(s + 0xb8) = uVar18;
          }
LAB_0104f92c:
          uVar32 = *(undefined8 *)(s + 0xd0);
          lVar16 = sqlite3_uri_parameter(uVar32,"nolock");
          if (lVar16 == 0) {
            bVar4 = false;
          }
          else {
            cVar5 = getSafetyLevel(lVar16,1,0);
            bVar4 = cVar5 != '\0';
          }
          s[0x11] = bVar4;
          if ((!bVar3) ||
             ((lVar16 = sqlite3_uri_parameter(uVar32,"immutable"), lVar16 != 0 &&
              (cVar5 = getSafetyLevel(lVar16,1,0), cVar5 != '\0')))) {
            local_d4 = 1;
            goto LAB_0104f3b8;
          }
          uVar36 = 0;
          bVar3 = true;
          goto LAB_0104f3d4;
        }
      }
      plVar31 = *(long **)(s + 0x48);
      if (*plVar31 != 0) {
        (**(code **)(*plVar31 + 8))(plVar31);
        *plVar31 = 0;
      }
      puVar35 = *(undefined8 **)(s + 0x110);
      if (puVar35 != (undefined8 *)0x0) {
        if ((puVar35 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= puVar35)) {
          iVar6 = (*DAT_01118580)(puVar35);
          DAT_0111a508 = DAT_0111a508 - iVar6;
          if (sqlite3Config != 0) {
            iVar6 = (*DAT_01118580)(puVar35);
            sqlite3Stat = sqlite3Stat - iVar6;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar35);
        }
        else {
          DAT_0111a500 = DAT_0111a500 + -1;
          *puVar35 = pcache1_g._128_8_;
          pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
          pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)pcache1_g._100_4_);
          pcache1_g._128_8_ = puVar35;
        }
      }
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(s);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
    }
    else {
      if (*param_2 == 0) {
        local_110 = 0;
        s = (c_char *)0x0;
        iVar21 = 1;
        local_f8 = (c_char *)0x0;
        uVar19 = 0;
LAB_0104f180:
        bVar3 = false;
        puVar13 = s;
        local_100 = param_2;
        goto LAB_0104f184;
      }
      uVar19 = (long)*(int *)(param_1 + 8) + 1;
      s = (c_char *)sqlite3Malloc(uVar19 * 2);
      if (s == (c_char *)0x0) goto LAB_0104f148;
      *s = 0;
      uVar7 = (**(code **)(param_1 + 0x40))(param_1,param_2,uVar19 & 0xffffffff,s);
      uVar28 = (int)(local_d4 << 7) >> 0x1f & 0x60e;
      if (uVar7 != 0x200) {
        uVar28 = uVar7;
      }
      uVar12 = strlen(s);
      uVar14 = strlen(param_2);
      pcVar1 = param_2 + (uVar14 & 0x3fffffff);
      local_f8 = pcVar1 + 1;
      cVar2 = *local_f8;
      s_00 = local_f8;
      while (cVar2 != 0) {
        uVar14 = strlen(s_00);
        uVar15 = strlen(s_00 + uVar14 + 1);
        pcVar1 = s_00 + uVar14 + 1 + uVar15;
        s_00 = pcVar1 + 1;
        cVar2 = *s_00;
      }
      if (uVar28 == 0) {
        uVar28 = (uint)uVar12 & 0x3fffffff;
        uVar19 = (ulong)uVar28;
        if ((int)(uVar28 + 8) <= *(int *)(param_1 + 8)) {
          local_110 = 0;
          iVar21 = ((int)pcVar1 - (int)local_f8) + 2;
          goto LAB_0104f180;
        }
        uVar28 = 0xe;
        sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xe038,&DAT_01004379);
      }
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(s);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
    }
    (*DAT_01118570)(s);
  }
  else {
    if (param_2 == (c_char *)0x0) {
      local_100 = (c_char *)0x0;
      puVar13 = (____const_u8)0x0;
      local_f8 = (____const_u8)0x0;
      bVar3 = true;
      uVar19 = 0;
      local_110 = 1;
      iVar21 = 1;
      goto LAB_0104f184;
    }
    if (*param_2 == 0) {
      s = (c_char *)0x0;
      local_f8 = (c_char *)0x0;
      local_110 = 1;
      iVar21 = 1;
      uVar19 = 0;
      goto LAB_0104f180;
    }
    uVar12 = strlen(param_2);
    puVar13 = (____u8)sqlite3Malloc(uVar12 + 1);
    if (puVar13 != (____u8)0x0) {
      memcpyFast(puVar13,param_2,uVar12 + 1);
      uVar12 = strlen(puVar13);
      iVar21 = 1;
      uVar19 = (ulong)((uint)uVar12 & 0x3fffffff);
      local_100 = (c_char *)0x0;
      local_f8 = (____const_u8)0x0;
      bVar3 = true;
      local_110 = 1;
      goto LAB_0104f184;
    }
LAB_0104f148:
    uVar28 = 7;
  }
LAB_0104f6a0:
  if (*plVar11 != 0) {
    sqlite3PagerClose(*plVar11,0);
  }
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(plVar11);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar11);
LAB_0104f6fc:
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(plVar10);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar10);
  *param_4 = 0;
  return uVar28;
LAB_0104f0c8:
  plVar11 = (long *)plVar11[0xe];
  goto joined_r0x0104f0bc;
LAB_0104f88c:
  do {
    plVar20 = plVar31;
    plVar31 = (long *)plVar20[5];
  } while ((long *)plVar20[5] != (long *)0x0);
  if ((ulong)plVar10[1] < (ulong)plVar20[1]) {
    plVar10[4] = (long)plVar20;
    plVar10[5] = 0;
    plVar20[5] = (long)plVar10;
  }
  else {
    lVar16 = 0x20;
    do {
      plVar31 = plVar20;
      plVar20 = (long *)plVar31[4];
      if (plVar20 == (long *)0x0) {
        plVar25 = (long *)0x0;
        plVar20 = plVar10;
        plVar26 = plVar31;
        goto LAB_0104fc74;
      }
    } while ((ulong)plVar20[1] < (ulong)plVar10[1]);
    lVar16 = 0x28;
    plVar10[4] = (long)plVar20;
    plVar25 = plVar31;
    plVar26 = plVar10;
LAB_0104fc74:
    *(long **)((long)plVar10 + lVar16) = plVar25;
    plVar20[5] = (long)plVar26;
    plVar31[4] = (long)plVar10;
  }
  goto LAB_0104fc80;
}

