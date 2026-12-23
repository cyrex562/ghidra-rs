
int vtabCallConstructor(long param_1,undefined8 *param_2,undefined8 *param_3,code *param_4,
                       undefined8 *param_5)

{
  ulong uVar1;
  c_char *pcVar2;
  uint uVar3;
  undefined4 uVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  usize uVar8;
  ____u8 dest;
  long *plVar9;
  undefined8 uVar10;
  long lVar11;
  undefined8 *puVar12;
  ulong uVar13;
  long lVar14;
  byte *pbVar15;
  ulong uVar16;
  long lVar17;
  c_char *pcVar18;
  char cVar19;
  long *plVar20;
  c_char *pcVar21;
  uint uVar22;
  ulong uVar23;
  long lVar24;
  byte *pbVar25;
  ulong uVar26;
  ulong uVar27;
  ulong uVar28;
  c_char *pcVar29;
  short sVar30;
  undefined8 uVar31;
  undefined8 uVar32;
  long local_88;
  long *local_80;
  undefined8 *puStack_78;
  undefined8 local_70;
  int local_68;
  
  lVar11 = *(long *)(param_1 + 0x230);
  uVar4 = *(undefined4 *)(param_2 + 8);
  uVar31 = param_2[9];
  local_88 = 0;
  for (; lVar11 != 0; lVar11 = *(long *)(lVar11 + 0x10)) {
    if (*(undefined8 **)(lVar11 + 8) == param_2) {
      uVar31 = sqlite3MPrintf(param_1,"vtable constructor called recursively: %s",*param_2);
      *param_5 = uVar31;
      return 6;
    }
  }
  pcVar29 = (c_char *)*param_2;
  if (pcVar29 == (c_char *)0x0) {
    return 7;
  }
  uVar8 = strlen(pcVar29);
  if (param_1 == 0) {
    dest = (____u8)sqlite3Malloc(uVar8 + 1);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar8 + 1);
  }
  if (dest == (____u8)0x0) {
    return 7;
  }
  memcpyFast(dest,pcVar29,uVar8 + 1);
  plVar9 = (long *)sqlite3Malloc(0x30);
  if (plVar9 == (long *)0x0) {
    if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xdc)) {
        *(undefined4 *)(param_1 + 400) = 1;
      }
      *(undefined2 *)(param_1 + 0x19c) = 0;
      *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
      if (*(long *)(param_1 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      }
    }
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,dest);
      return 7;
    }
    if (dest < *(____u8 *)(param_1 + 0x1e8)) {
      if (dest < *(____u8 *)(param_1 + 0x1d8)) {
        if (dest < *(____u8 *)(param_1 + 0x1e0)) goto LAB_01080824;
        uVar31 = *(undefined8 *)(param_1 + 0x1c0);
        *(____u8 *)(param_1 + 0x1c0) = dest;
      }
      else {
        uVar31 = *(undefined8 *)(param_1 + 0x1d0);
        *(____u8 *)(param_1 + 0x1d0) = dest;
      }
      *(undefined8 *)dest = uVar31;
    }
    else {
LAB_01080824:
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(dest);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(dest);
    }
    return 7;
  }
  *plVar9 = param_1;
  plVar9[1] = (long)param_3;
  plVar9[3] = 0;
  plVar9[2] = 0;
  plVar9[5] = 0;
  plVar9[4] = 0;
  lVar14 = param_2[0xc];
  lVar11 = *(long *)(param_1 + 0x20);
  *(undefined1 *)((long)plVar9 + 0x1d) = 1;
  if (lVar14 == 0) {
    lVar17 = -0x8000;
  }
  else {
    lVar17 = -0x100000000;
    plVar20 = (long *)(lVar11 + 0x18);
    do {
      lVar24 = *plVar20;
      lVar17 = lVar17 + 0x100000000;
      plVar20 = plVar20 + 4;
    } while (lVar24 != lVar14);
    lVar17 = lVar17 >> 0x20;
  }
  local_70 = *(undefined8 *)(param_1 + 0x230);
  uVar10 = param_3[3];
  local_68 = 0;
  *(undefined8 *)(param_2[9] + 8) = *(undefined8 *)(lVar11 + lVar17 * 0x20);
  *(long ***)(param_1 + 0x230) = &local_80;
  local_80 = plVar9;
  puStack_78 = param_2;
  iVar6 = (*param_4)(param_1,uVar10,uVar4,uVar31,plVar9 + 2,&local_88);
  *(undefined8 *)(param_1 + 0x230) = local_70;
  if (iVar6 == 0) {
    puVar12 = (undefined8 *)plVar9[2];
    if (puVar12 == (undefined8 *)0x0) {
LAB_01080874:
      iVar6 = 0;
    }
    else {
      *puVar12 = 0;
      puVar12[1] = 0;
      puVar12[2] = 0;
      iVar6 = *(int *)(param_3 + 2);
      *(undefined8 *)plVar9[2] = *param_3;
      *(int *)(param_3 + 2) = iVar6 + 1;
      *(undefined4 *)(plVar9 + 3) = 1;
      if (local_68 == 0) {
        uVar31 = sqlite3MPrintf(param_1,"vtable constructor did not declare schema: %s",*param_2);
        *param_5 = uVar31;
        sqlite3VtabUnlock(plVar9);
        iVar6 = 1;
      }
      else {
        sVar30 = *(short *)((long)param_2 + 0x36);
        plVar9[5] = param_2[10];
        param_2[10] = plVar9;
        if (sVar30 < 1) goto LAB_01080874;
        lVar14 = param_2[1];
        lVar11 = 0;
        uVar22 = 0;
        do {
          puVar12 = (undefined8 *)(lVar14 + lVar11 * 0x10);
          if ((*(ushort *)((long)puVar12 + 0xe) >> 2 & 1) == 0) {
            if (*(byte *)(puVar12 + 1) >> 4 == 0) {
              pcVar29 = (c_char *)0x100607c;
              goto LAB_0108048c;
            }
            pcVar29 = (&sqlite3StdType)[(*(byte *)(puVar12 + 1) >> 4) - 1];
            if (pcVar29 != (c_char *)0x0) goto LAB_0108048c;
LAB_0108042c:
            *(uint *)(param_2 + 6) = *(uint *)(param_2 + 6) | uVar22;
          }
          else {
            pcVar29 = (c_char *)*puVar12;
            uVar8 = strlen(pcVar29);
            pcVar29 = pcVar29 + uVar8 + 1;
LAB_0108048c:
            uVar8 = strlen(pcVar29);
            uVar3 = (uint)uVar8 & 0x3fffffff;
            if ((uVar8 & 0x3fffffff) == 0) goto LAB_0108042c;
            uVar13 = uVar8 & 0x3fffffff;
            if ((*pcVar29 & 0xdf) != 0x48) {
              cVar19 = 'h';
              pbVar15 = pcVar29;
LAB_01080534:
              if (cVar19 == sqlite3UpperToLower[*pbVar15]) goto LAB_01080544;
LAB_0108055c:
              if (uVar3 != 1) {
                pbVar15 = pcVar29 + 3;
                lVar17 = uVar13 - 1;
                uVar16 = 1;
                do {
                  pbVar25 = pcVar29 + uVar16;
                  if ((pbVar15[-2] & 0xdf) == 0x48) {
                    if ((pbVar15[-1] & 0xdf) != 0x49) {
                      pbVar25 = pbVar25 + 1;
                      cVar19 = 'i';
                      goto LAB_01080628;
                    }
                    if ((*pbVar15 & 0xdf) != 0x44) {
                      pbVar25 = pbVar25 + 2;
                      cVar19 = 'd';
                      goto LAB_01080628;
                    }
                    if ((pbVar15[1] & 0xdf) != 0x44) {
                      pbVar25 = pbVar25 + 3;
                      cVar19 = 'd';
                      goto LAB_01080628;
                    }
                    if ((pbVar15[2] & 0xdf) != 0x45) {
                      pbVar25 = pbVar25 + 4;
                      cVar19 = 'e';
                      goto LAB_01080628;
                    }
                    pbVar25 = pbVar15 + 3;
                    if ((*pbVar25 & 0xdf) != 0x4e) {
                      cVar19 = 'n';
                      goto LAB_01080628;
                    }
LAB_01080638:
                    if ((pbVar15[-3] == 0x20) && (bVar5 = pbVar15[4], (bVar5 & 0xdf) == 0)) {
                      pcVar21 = pbVar15 + -2;
                      goto LAB_01080654;
                    }
                  }
                  else {
                    cVar19 = 'h';
LAB_01080628:
                    if (cVar19 == sqlite3UpperToLower[*pbVar25]) goto LAB_01080638;
                  }
                  lVar17 = lVar17 + -1;
                  uVar16 = uVar16 + 1;
                  pbVar15 = pbVar15 + 1;
                } while (lVar17 != 0);
              }
              goto LAB_0108042c;
            }
            if ((pcVar29[1] & 0xdf) != 0x49) {
              cVar19 = 'i';
              pbVar15 = pcVar29 + 1;
              goto LAB_01080534;
            }
            pbVar15 = pcVar29 + 2;
            if (((*pbVar15 & 0xdf) != 0x44) || (pbVar15 = pcVar29 + 3, (*pbVar15 & 0xdf) != 0x44)) {
              cVar19 = 'd';
              goto LAB_01080534;
            }
            if ((pcVar29[4] & 0xdf) != 0x45) {
              cVar19 = 'e';
              pbVar15 = pcVar29 + 4;
              goto LAB_01080534;
            }
            if ((pcVar29[5] & 0xdf) != 0x4e) {
              cVar19 = 'n';
              pbVar15 = pcVar29 + 5;
              goto LAB_01080534;
            }
LAB_01080544:
            bVar5 = pcVar29[6];
            if ((bVar5 & 0xdf) != 0) goto LAB_0108055c;
            uVar16 = 0;
            pcVar21 = pcVar29;
LAB_01080654:
            uVar22 = 6;
            if (bVar5 != 0) {
              uVar22 = 7;
            }
            uVar23 = (ulong)uVar22;
            if ((int)uVar16 + uVar22 <= uVar3) {
              uVar26 = uVar16 & 0xffffffff;
              lVar14 = uVar23 + uVar26;
              uVar1 = (uVar13 - lVar14) + 1;
              if (7 < uVar1) {
                if (uVar1 < 0x20) {
                  uVar27 = 0;
                }
                else {
                  uVar27 = uVar1 & 0xffffffffffffffe0;
                  pcVar18 = pcVar29 + uVar26 + 0x10;
                  uVar28 = uVar1 & 0xffffffffffffffe0;
                  do {
                    pcVar2 = pcVar18 + uVar23;
                    uVar28 = uVar28 - 0x20;
                    uVar31 = *(undefined8 *)(pcVar2 + -0x10);
                    uVar32 = *(undefined8 *)(pcVar2 + 8);
                    uVar10 = *(undefined8 *)pcVar2;
                    *(undefined8 *)(pcVar18 + -8) = *(undefined8 *)(pcVar2 + -8);
                    *(undefined8 *)(pcVar18 + -0x10) = uVar31;
                    *(undefined8 *)(pcVar18 + 8) = uVar32;
                    *(undefined8 *)pcVar18 = uVar10;
                    pcVar18 = pcVar18 + 0x20;
                  } while (uVar28 != 0);
                  if (uVar1 == uVar27) goto LAB_0108071c;
                  if ((uVar1 & 0x18) == 0) {
                    uVar26 = uVar27 + uVar26;
                    lVar14 = lVar14 + uVar27;
                    goto LAB_010806fc;
                  }
                }
                uVar28 = uVar1 & 0xfffffffffffffff8;
                lVar24 = uVar27 + uVar26;
                uVar26 = uVar28 + uVar26;
                lVar14 = lVar14 + uVar28;
                lVar17 = uVar27 - uVar28;
                pcVar18 = pcVar29 + lVar24;
                do {
                  lVar17 = lVar17 + 8;
                  *(undefined8 *)pcVar18 = *(undefined8 *)(pcVar18 + uVar23);
                  pcVar18 = pcVar18 + 8;
                } while (lVar17 != 0);
                if (uVar1 == uVar28) goto LAB_0108071c;
              }
LAB_010806fc:
              uVar23 = uVar26 + uVar23;
              pcVar18 = pcVar29 + lVar14;
              pcVar29 = pcVar29 + uVar26;
              do {
                uVar23 = uVar23 + 1;
                *pcVar29 = *pcVar18;
                pcVar18 = pcVar18 + 1;
                pcVar29 = pcVar29 + 1;
              } while (uVar23 <= uVar13);
            }
LAB_0108071c:
            if (((int)uVar16 != 0) && (*pcVar21 == 0)) {
              pcVar21[-1] = 0;
            }
            lVar14 = param_2[1];
            uVar22 = 0x400;
            sVar30 = *(short *)((long)param_2 + 0x36);
            lVar17 = lVar14 + lVar11 * 0x10;
            *(uint *)(param_2 + 6) = *(uint *)(param_2 + 6) | 2;
            *(ushort *)(lVar17 + 0xe) = *(ushort *)(lVar17 + 0xe) | 2;
          }
          lVar11 = lVar11 + 1;
        } while (lVar11 < sVar30);
        iVar6 = 0;
        if (param_1 == 0) goto LAB_0108091c;
      }
    }
  }
  else {
    if (((iVar6 == 7) && (*(char *)(param_1 + 99) == '\0')) && (*(char *)(param_1 + 100) == '\0')) {
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xdc)) {
        *(undefined4 *)(param_1 + 400) = 1;
      }
      *(undefined2 *)(param_1 + 0x19c) = 0;
      *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
      if (*(long *)(param_1 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      }
    }
    if (local_88 == 0) {
      uVar31 = sqlite3MPrintf(param_1,"vtable constructor failed: %s",dest);
      *param_5 = uVar31;
      if (*(long *)(param_1 + 0x2f8) == 0) goto LAB_0108078c;
    }
    else {
      uVar31 = sqlite3MPrintf(param_1,"%s");
      lVar11 = local_88;
      *param_5 = uVar31;
      if (local_88 != 0) {
        if (sqlite3Config != 0) {
          iVar7 = (*DAT_01118580)(local_88);
          sqlite3Stat = sqlite3Stat - iVar7;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar11);
      }
      if (*(long *)(param_1 + 0x2f8) == 0) {
LAB_0108078c:
        if (plVar9 < *(long **)(param_1 + 0x1e8)) {
          if (plVar9 < *(long **)(param_1 + 0x1d8)) {
            if (plVar9 < *(long **)(param_1 + 0x1e0)) goto LAB_010807b0;
            lVar11 = *(long *)(param_1 + 0x1c0);
            *(long **)(param_1 + 0x1c0) = plVar9;
          }
          else {
            lVar11 = *(long *)(param_1 + 0x1d0);
            *(long **)(param_1 + 0x1d0) = plVar9;
          }
          *plVar9 = lVar11;
        }
        else {
LAB_010807b0:
          if (sqlite3Config != 0) {
            iVar7 = (*DAT_01118580)(plVar9);
            sqlite3Stat = sqlite3Stat - iVar7;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(plVar9);
        }
        goto LAB_010808d8;
      }
    }
    measureAllocationSize(param_1,plVar9);
  }
LAB_010808d8:
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,dest);
    return iVar6;
  }
  if (dest < *(____u8 *)(param_1 + 0x1e8)) {
    if (*(____u8 *)(param_1 + 0x1d8) <= dest) {
      uVar31 = *(undefined8 *)(param_1 + 0x1d0);
      *(____u8 *)(param_1 + 0x1d0) = dest;
      *(undefined8 *)dest = uVar31;
      return iVar6;
    }
    if (*(____u8 *)(param_1 + 0x1e0) <= dest) {
      uVar31 = *(undefined8 *)(param_1 + 0x1c0);
      *(____u8 *)(param_1 + 0x1c0) = dest;
      *(undefined8 *)dest = uVar31;
      return iVar6;
    }
  }
LAB_0108091c:
  if (sqlite3Config != 0) {
    iVar7 = (*DAT_01118580)(dest);
    sqlite3Stat = sqlite3Stat - iVar7;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(dest);
  return iVar6;
}

