
ulong allocateBtreePage(long param_1,long *param_2,uint *param_3,uint param_4,char param_5)

{
  char cVar1;
  long lVar2;
  long lVar3;
  undefined4 *puVar4;
  long lVar5;
  uint uVar6;
  ulong uVar7;
  undefined8 uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint *puVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  ulong uVar17;
  long lVar18;
  long in_FS_OFFSET;
  bool bVar19;
  int local_68;
  long local_50;
  long local_48;
  long local_40;
  
  lVar2 = *(long *)(param_1 + 0x18);
  uVar11 = *(uint *)(*(long *)(lVar2 + 0x50) + 0x24);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar6 = *(uint *)(param_1 + 0x40);
  local_50 = 0;
  uVar10 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18;
  if (uVar10 < uVar6) {
    if (uVar11 == 0) {
      cVar1 = *(char *)(param_1 + 0x23);
      uVar7 = sqlite3PagerWrite(*(undefined8 *)(lVar2 + 0x70));
      if ((int)uVar7 == 0) {
        bVar19 = cVar1 == '\0';
        uVar6 = *(uint *)(param_1 + 0x40);
        uVar10 = sqlite3PendingByte / *(uint *)(param_1 + 0x34);
        uVar11 = uVar6 + 1;
        *(uint *)(param_1 + 0x40) = uVar11;
        if (uVar6 == uVar10) {
          uVar11 = uVar10 + 2;
          *(uint *)(param_1 + 0x40) = uVar11;
        }
        if (*(char *)(param_1 + 0x21) != '\0') {
          uVar6 = 0;
          if (1 < uVar11) {
            iVar14 = (uVar11 - 2) - (uVar11 - 2) % (*(uint *)(param_1 + 0x38) / 5 + 1);
            uVar6 = iVar14 + 2;
            if (uVar6 == uVar10 + 1) {
              uVar6 = iVar14 + 3;
            }
          }
          if (uVar11 == uVar6) {
            local_48 = 0;
            uVar7 = btreeGetUnusedPage(param_1,uVar11,&local_48,bVar19);
            lVar2 = local_48;
            if ((int)uVar7 != 0) goto LAB_00455ad4;
            uVar11 = sqlite3PagerWrite(*(undefined8 *)(local_48 + 0x70));
            releasePage_part_0_isra_0(*(undefined8 *)(lVar2 + 0x70));
            uVar7 = (ulong)uVar11;
            if (uVar11 != 0) goto LAB_00455ad4;
            uVar6 = *(uint *)(param_1 + 0x40);
            uVar10 = sqlite3PendingByte / *(uint *)(param_1 + 0x34);
            uVar11 = uVar6 + 1;
            *(uint *)(param_1 + 0x40) = uVar11;
            if (uVar6 == uVar10) {
              uVar11 = uVar6 + 2;
              *(uint *)(param_1 + 0x40) = uVar11;
            }
          }
        }
        *(uint *)(*(long *)(*(long *)(param_1 + 0x18) + 0x50) + 0x1c) =
             uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18;
        uVar11 = *(uint *)(param_1 + 0x40);
        *param_3 = uVar11;
        uVar7 = btreeGetUnusedPage(param_1,uVar11,param_2,bVar19);
        if ((int)uVar7 == 0) {
          uVar7 = sqlite3PagerWrite(*(undefined8 *)(*param_2 + 0x70));
          if ((int)uVar7 == 0) {
LAB_00455bf4:
            uVar7 = 0;
          }
          else {
            if (*param_2 != 0) {
              releasePage_part_0_isra_0(*(undefined8 *)(*param_2 + 0x70));
              uVar7 = uVar7 & 0xffffffff;
            }
            *param_2 = 0;
          }
        }
      }
    }
    else {
      bVar19 = param_5 == '\x02';
      if ((param_5 == '\x01') && (bVar19 = false, param_4 <= uVar6)) {
        uVar7 = ptrmapGet(param_1,param_4,&local_48,0);
        if ((int)uVar7 != 0) goto LAB_00455ad4;
        bVar19 = (char)local_48 == '\x02';
        param_5 = '\x01';
      }
      uVar7 = sqlite3PagerWrite(*(undefined8 *)(lVar2 + 0x70));
      if ((int)uVar7 == 0) {
        uVar11 = uVar10 - 1;
        local_68 = 0;
        *(uint *)(*(long *)(lVar2 + 0x50) + 0x24) =
             uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 * 0x1000000
        ;
        lVar18 = 0;
LAB_00455b49:
        if (lVar18 == 0) {
          uVar11 = *(uint *)(*(long *)(lVar2 + 0x50) + 0x20);
        }
        else {
          uVar11 = **(uint **)(lVar18 + 0x50);
        }
        uVar11 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 | uVar11 << 0x18
        ;
        if ((uVar6 < uVar11) || (local_68 == uVar10 + 1)) {
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1181b,
                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
          uVar7 = 0xb;
          goto LAB_00456233;
        }
        uVar7 = btreeGetUnusedPage(param_1,uVar11,&local_50,0);
        lVar5 = local_50;
        if ((int)uVar7 != 0) goto LAB_00456233;
        lVar3 = *(long *)(local_50 + 0x50);
        uVar9 = *(uint *)(lVar3 + 4);
        if ((uVar9 == 0) && ((bool)(bVar19 ^ 1U))) {
          uVar10 = sqlite3PagerWrite(*(undefined8 *)(local_50 + 0x70));
          if (uVar10 != 0) goto LAB_004562fb;
          puVar4 = *(undefined4 **)(lVar5 + 0x50);
          *param_3 = uVar11;
          *(undefined4 *)(*(long *)(lVar2 + 0x50) + 0x20) = *puVar4;
          *param_2 = lVar5;
          if (lVar18 != 0) {
LAB_00455bea:
            sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
          }
          goto LAB_00455bf4;
        }
        uVar15 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
        if ((*(uint *)(param_1 + 0x38) >> 2) - 2 < uVar15) {
          uVar8 = 0x11838;
LAB_004562dc:
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar8,
                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
          uVar10 = 0xb;
          goto LAB_004562fb;
        }
        if (bVar19) {
          if ((uVar11 == param_4) || ((uVar11 < param_4 && (param_5 == '\x02')))) {
            uVar8 = *(undefined8 *)(local_50 + 0x70);
            *param_3 = uVar11;
            *param_2 = local_50;
            uVar10 = sqlite3PagerWrite(uVar8);
            if (uVar10 != 0) goto LAB_004562fb;
            if (uVar9 == 0) {
              if (lVar18 == 0) {
                *(undefined4 *)(*(long *)(lVar2 + 0x50) + 0x20) = **(undefined4 **)(lVar5 + 0x50);
                uVar7 = 0;
                goto LAB_00455ad4;
              }
              uVar6 = sqlite3PagerWrite(*(undefined8 *)(lVar18 + 0x70));
              if (uVar6 == 0) {
                **(undefined4 **)(lVar18 + 0x50) = **(undefined4 **)(lVar5 + 0x50);
                goto LAB_00455bea;
              }
            }
            else {
              uVar11 = *(uint *)(*(long *)(lVar5 + 0x50) + 8);
              uVar10 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                       uVar11 << 0x18;
              if (uVar6 < uVar10) {
                sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1185a,
                            "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
                uVar10 = 0xb;
                goto LAB_004562fb;
              }
              uVar10 = btreeGetUnusedPage(param_1,uVar10,&local_48,0);
              lVar3 = local_48;
              if (uVar10 != 0) goto LAB_004562fb;
              uVar10 = sqlite3PagerWrite(*(undefined8 *)(local_48 + 0x70));
              if (uVar10 != 0) {
                releasePage_part_0_isra_0(*(undefined8 *)(lVar3 + 0x70));
                goto LAB_004562fb;
              }
              uVar15 = uVar15 - 1;
              **(undefined4 **)(lVar3 + 0x50) = **(undefined4 **)(lVar5 + 0x50);
              *(uint *)(*(long *)(lVar3 + 0x50) + 4) =
                   uVar15 >> 0x18 | (uVar15 & 0xff0000) >> 8 | (uVar15 & 0xff00) << 8 |
                   uVar15 * 0x1000000;
              memcpy((void *)(*(long *)(lVar3 + 0x50) + 8),(void *)(*(long *)(lVar5 + 0x50) + 0xc),
                     (ulong)(uVar15 * 4));
              sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar3 + 0x70));
              if (lVar18 == 0) {
                *(uint *)(*(long *)(lVar2 + 0x50) + 0x20) = uVar11;
                uVar7 = 0;
                goto LAB_00455ad4;
              }
              uVar6 = sqlite3PagerWrite(*(undefined8 *)(lVar18 + 0x70));
              if (uVar6 == 0) {
                **(uint **)(lVar18 + 0x50) = uVar11;
                sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
                uVar7 = 0;
                goto LAB_00455ad4;
              }
            }
            sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
            uVar7 = (ulong)uVar6;
            goto LAB_0045623c;
          }
          if (uVar9 != 0) {
            if (param_4 != 0) goto LAB_00455e00;
            uVar11 = *(uint *)(lVar3 + 8);
            uVar11 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                     uVar11 << 0x18;
            if ((uVar6 < uVar11) || (uVar11 < 2)) goto LAB_00456387;
          }
          if (lVar18 != 0) {
            sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
          }
LAB_00455f00:
          local_68 = local_68 + 1;
          bVar19 = true;
          lVar18 = lVar5;
          goto LAB_00455b49;
        }
        if (uVar9 != 0) {
          if (param_4 == 0) {
            uVar11 = *(uint *)(lVar3 + 8);
            uVar9 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                    uVar11 << 0x18;
            if ((uVar9 <= uVar6) && (1 < uVar9)) {
              puVar13 = (uint *)(lVar3 + 8);
              uVar11 = 0;
LAB_00455d59:
              uVar8 = *(undefined8 *)(local_50 + 0x70);
              *param_3 = uVar9;
              uVar10 = sqlite3PagerWrite(uVar8);
              if (uVar10 != 0) goto LAB_004562fb;
              uVar6 = uVar15 - 1;
              if (uVar11 < uVar6) {
                *puVar13 = *(uint *)(lVar3 + (ulong)(uVar15 * 4 + 4));
              }
              *(uint *)(lVar3 + 4) =
                   uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 |
                   uVar6 * 0x1000000;
              uVar11 = *param_3;
              if (*(uint **)(param_1 + 0x60) == (uint *)0x0) {
                uVar6 = 1;
              }
              else {
                uVar6 = 0;
                if (uVar11 <= **(uint **)(param_1 + 0x60)) {
                  uVar6 = sqlite3BitvecTestNotNull();
                  uVar6 = uVar6 ^ 1;
                }
              }
              uVar11 = btreeGetUnusedPage(param_1,uVar11,param_2,uVar6);
              if (uVar11 == 0) {
                uVar11 = sqlite3PagerWrite(*(undefined8 *)(*param_2 + 0x70));
                if (uVar11 == 0) {
                  if (lVar18 == 0) {
                    sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
                    uVar7 = 0;
                  }
                  else {
                    sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
                    sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
                    uVar7 = 0;
                  }
                  goto LAB_00455ad4;
                }
                if (*param_2 != 0) {
                  releasePage_part_0_isra_0(*(undefined8 *)(*param_2 + 0x70));
                }
                *param_2 = 0;
              }
              if (lVar18 == 0) {
                sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
                uVar7 = (ulong)uVar11;
              }
              else {
                sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
                sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
                uVar7 = (ulong)uVar11;
              }
              goto LAB_00455ad4;
            }
          }
          else {
LAB_00455e00:
            if (param_5 == '\x02') {
              uVar17 = 8;
              uVar11 = 0;
              do {
                puVar13 = (uint *)(uVar17 + lVar3);
                uVar9 = *puVar13;
                uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                        uVar9 << 0x18;
                if (uVar9 <= param_4) goto LAB_00455e8b;
                uVar11 = uVar11 + 1;
                uVar17 = (ulong)((int)uVar17 + 4);
              } while (uVar11 < uVar15);
              uVar9 = *(uint *)(lVar3 + 8);
              puVar13 = (uint *)(lVar3 + 8);
              uVar11 = 0;
              uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                      uVar9 << 0x18;
            }
            else {
              uVar11 = *(uint *)(lVar3 + 8);
              uVar9 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                      uVar11 << 0x18;
              iVar16 = uVar9 - param_4;
              iVar14 = iVar16;
              if (iVar16 < 0) {
                iVar14 = 0x7fffffff;
                if (iVar16 != -0x80000000) {
                  iVar14 = -iVar16;
                }
              }
              uVar17 = 0xc;
              uVar12 = 1;
              uVar11 = 0;
              if (uVar15 < 2) {
                puVar13 = (uint *)(lVar3 + 8);
              }
              else {
                do {
                  uVar9 = *(uint *)(lVar3 + uVar17);
                  iVar16 = (uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                           uVar9 << 0x18) - param_4;
                  if (iVar16 < 0) {
                    if (iVar16 != -0x80000000) {
                      iVar16 = -iVar16;
                      goto LAB_00455e67;
                    }
                  }
                  else {
LAB_00455e67:
                    if (iVar16 < iVar14) {
                      uVar11 = uVar12;
                      iVar14 = iVar16;
                    }
                  }
                  uVar12 = uVar12 + 1;
                  uVar17 = (ulong)((int)uVar17 + 4);
                } while (uVar12 != uVar15);
                puVar13 = (uint *)((ulong)(uVar11 * 4 + 8) + lVar3);
                uVar9 = *puVar13;
                uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                        uVar9 << 0x18;
              }
            }
LAB_00455e8b:
            if ((uVar9 <= uVar6) && (1 < uVar9)) {
              if (((uVar9 == param_4) || ((bool)(bVar19 ^ 1U))) ||
                 ((uVar9 < param_4 && (param_5 == '\x02')))) goto LAB_00455d59;
              if (lVar18 != 0) {
                sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
                uVar7 = uVar7 & 0xffffffff;
              }
              if (bVar19) goto LAB_00455f00;
              goto LAB_00455d09;
            }
          }
LAB_00456387:
          uVar8 = 0x1189b;
          goto LAB_004562dc;
        }
        if (lVar18 != 0) {
          sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
          uVar7 = uVar7 & 0xffffffff;
        }
LAB_00455d09:
        uVar10 = (uint)uVar7;
        lVar18 = 0;
LAB_004562fb:
        sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
        uVar7 = (ulong)uVar10;
LAB_00456233:
        if (lVar18 != 0) {
LAB_0045623c:
          sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
          uVar7 = uVar7 & 0xffffffff;
        }
      }
    }
  }
  else {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x117e3,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar7 = 0xb;
  }
LAB_00455ad4:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7;
}

