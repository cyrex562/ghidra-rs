
void wherePathSolver(undefined8 *param_1,uint param_2)

{
  short sVar1;
  byte bVar2;
  byte bVar3;
  ushort uVar4;
  uint uVar5;
  short sVar6;
  bool bVar7;
  char cVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  ulong *puVar12;
  uint uVar13;
  uint uVar14;
  int *piVar15;
  uint uVar16;
  uint uVar17;
  int iVar18;
  long *plVar19;
  uint uVar20;
  short *psVar21;
  long lVar22;
  ulong uVar23;
  ulong uVar24;
  ulong uVar25;
  long lVar26;
  short sVar27;
  ulong *puVar28;
  ulong *puVar29;
  short sVar30;
  uint uVar31;
  ulong *puVar32;
  uint uVar33;
  short sVar34;
  uint uVar35;
  int iVar36;
  int iVar37;
  long lVar38;
  ulong *puVar39;
  ulong uVar40;
  ulong *puVar41;
  ulong uVar42;
  ulong uVar43;
  ulong uVar44;
  uint uVar45;
  long *plVar46;
  uint uVar47;
  ulong *local_a0;
  ulong local_70;
  ulong local_68;
  
  bVar2 = *(byte *)(param_1 + 8);
  uVar40 = (ulong)bVar2;
  plVar46 = (long *)*param_1;
  uVar42 = 0;
  lVar38 = *plVar46;
  uVar20 = 5;
  if (bVar2 != 2) {
    uVar20 = 10;
  }
  uVar5 = bVar2 - 1;
  if (bVar2 == 0 || uVar5 == 0) {
    uVar20 = 1;
  }
  if (((param_2 & 0xffff) != 0) && ((uint *)param_1[2] != (uint *)0x0)) {
    uVar42 = (ulong)*(uint *)param_1[2];
  }
  puVar12 = (ulong *)sqlite3DbMallocRawNN
                               (lVar38,(long)(int)((int)(uVar42 << 1) +
                                                  uVar20 * 2 * ((uint)bVar2 * 8 + 0x20)));
  if (puVar12 == (ulong *)0x0) {
    return;
  }
  puVar29 = puVar12 + (ulong)uVar20 * 4;
  local_a0 = puVar29 + (ulong)uVar20 * 4;
  uVar16 = uVar20 * 2 + 1;
  puVar29[1] = 0;
  *puVar29 = 0;
  puVar29[3] = 0;
  puVar29[2] = 0;
  lVar22 = 0x18;
  do {
    uVar16 = uVar16 - 1;
    *(ulong **)((long)puVar12 + lVar22) = local_a0;
    local_a0 = local_a0 + uVar40;
    lVar22 = lVar22 + 0x20;
  } while (1 < uVar16);
  iVar11 = (int)uVar42;
  if (iVar11 == 0) {
    uVar16 = *(uint *)(plVar46 + 0x17);
    local_a0 = (ulong *)0x0;
    if (0x2f < uVar16) {
      uVar16 = 0x30;
    }
    *(short *)(puVar29 + 2) = (short)uVar16;
    if (bVar2 != 0) goto LAB_010c3b9c;
  }
  else {
    fastMemset((____u8)local_a0,0,-(uVar42 >> 0x1f) & 0xfffffffe00000000 | uVar42 << 1);
    uVar16 = *(uint *)(plVar46 + 0x17);
    if (0x2f < uVar16) {
      uVar16 = 0x30;
    }
    iVar18 = iVar11;
    if (bVar2 != 0) {
      iVar18 = -1;
    }
    *(char *)((long)puVar29 + 0x16) = (char)iVar18;
    *(short *)(puVar29 + 2) = (short)uVar16;
    if (bVar2 != 0) {
LAB_010c3b9c:
      uVar16 = uVar20;
      if (uVar20 < 3) {
        uVar16 = 2;
      }
      uVar13 = 0;
      uVar14 = 0;
      local_70 = 0;
      uVar31 = 0;
      sVar27 = 0;
      uVar45 = 1;
      puVar39 = puVar12;
      puVar28 = puVar29;
      do {
        puVar29 = puVar39;
        if ((int)uVar45 < 1) {
          uVar33 = 0;
        }
        else {
          uVar47 = 0;
          uVar33 = 0;
          puVar39 = puVar28;
          do {
            for (puVar32 = (ulong *)param_1[10]; puVar32 != (ulong *)0x0;
                puVar32 = (ulong *)puVar32[8]) {
              local_68 = 0;
              cVar8 = *(char *)((long)puVar39 + 0x16);
              uVar42 = (ulong)cVar8;
              uVar10 = (uint)cVar8;
              uVar43 = *puVar39;
              if ((((*puVar32 & (uVar43 ^ 0xffffffffffffffff)) == 0) &&
                  (uVar44 = puVar32[1], (uVar44 & uVar43) == 0)) &&
                 ((sVar1 = (short)puVar39[2], (*(byte *)((long)puVar32 + 0x29) >> 6 & 1) == 0 ||
                  (2 < sVar1)))) {
                sVar30 = *(short *)((long)puVar32 + 0x12);
                uVar17 = (uint)sVar30;
                uVar35 = (uint)(short)(sVar1 + *(short *)((long)puVar32 + 0x14));
                iVar18 = (int)sVar30;
                iVar36 = (int)sVar30;
                if (iVar18 < (int)uVar35) {
                  if (iVar36 + 0x31 < (int)uVar35) {
                    uVar17 = uVar35;
                  }
                  else if (iVar36 + 0x1f < (int)uVar35) {
                    uVar17 = uVar35 + 1;
                  }
                  else {
                    uVar17 = uVar35 + (byte)sqlite3LogEstAdd_x[(long)(int)uVar35 - (long)iVar18];
                  }
                }
                else if ((int)sVar30 <= (int)(uVar35 + 0x31)) {
                  if ((int)(uVar35 + 0x1f) < (int)sVar30) {
                    uVar17 = iVar36 + 1;
                  }
                  else {
                    uVar17 = iVar36 + (uint)(byte)sqlite3LogEstAdd_x
                                                  [(long)iVar18 - (long)(int)uVar35];
                  }
                }
                sVar30 = *(short *)((long)puVar39 + 0x14);
                uVar35 = (uint)sVar30;
                sVar34 = (short)uVar17;
                iVar18 = (int)sVar34;
                iVar36 = (int)sVar30;
                iVar37 = (int)sVar30;
                uVar9 = (uint)cVar8;
                if (iVar18 < iVar36) {
                  if (iVar37 <= iVar18 + 0x31) {
                    if (iVar18 + 0x1f < (int)sVar30) {
                      uVar35 = iVar37 + 1;
                      sVar30 = *(short *)((long)puVar32 + 0x16);
                      goto joined_r0x010c3ebc;
                    }
                    uVar35 = iVar37 + (uint)(byte)sqlite3LogEstAdd_x[(long)iVar36 - (long)sVar34];
                  }
                  sVar30 = *(short *)((long)puVar32 + 0x16);
joined_r0x010c3e08:
                  if ((int)uVar9 < 0) goto LAB_010c3d90;
LAB_010c3e2c:
                  local_68 = puVar39[1];
                  if ((uVar9 >> 7 & 1) == 0) goto LAB_010c3e38;
LAB_010c3e8c:
                  sVar34 = (short)uVar35 + -2;
                }
                else {
                  if (sVar30 + 0x31 < iVar18) {
                    sVar30 = *(short *)((long)puVar32 + 0x16);
                    uVar35 = uVar17;
                    goto joined_r0x010c3e08;
                  }
                  if (iVar37 + 0x1f < iVar18) {
                    sVar30 = *(short *)((long)puVar32 + 0x16);
                    uVar35 = uVar17 + 1;
                    goto joined_r0x010c3e08;
                  }
                  uVar35 = uVar17 + (byte)sqlite3LogEstAdd_x[(long)sVar34 - (long)iVar36];
                  sVar30 = *(short *)((long)puVar32 + 0x16);
joined_r0x010c3ebc:
                  if (-1 < (int)uVar9) goto LAB_010c3e2c;
LAB_010c3d90:
                  uVar42 = wherePathSatisfiesOrderBy
                                     (param_1,param_1[2],puVar39,
                                      *(undefined2 *)((long)param_1 + 0x3c),local_70,puVar32,
                                      &local_68);
                  uVar10 = (uint)uVar42;
                  if ((uVar10 >> 7 & 1) != 0) goto LAB_010c3e8c;
LAB_010c3e38:
                  sVar34 = (short)uVar35;
                  uVar10 = (uint)uVar42;
                  iVar18 = iVar11 - (char)uVar42;
                  if (iVar18 == 0 || iVar11 < (char)uVar42) goto LAB_010c3e8c;
                  uVar4 = *(ushort *)((long)local_a0 + (uVar42 & 0xff) * 2);
                  uVar17 = (uint)uVar4;
                  if (uVar4 == 0) {
                    uVar17 = 0;
                    if (iVar11 != 0) {
                      uVar17 = (iVar18 * 100) / iVar11;
                    }
                    uVar23 = (ulong)(int)uVar17;
                    if (uVar17 < 8) {
                      if (1 < uVar17) {
                        iVar18 = 0x28;
                        do {
                          bVar7 = uVar23 < 4;
                          uVar23 = uVar23 << 1;
                          iVar18 = iVar18 + -10;
                        } while (bVar7);
                        goto LAB_010c3f10;
                      }
                      iVar18 = 0xffbe;
                      uVar4 = *(ushort *)((long)param_1 + 0x3c);
                      uVar17 = (uint)uVar4;
                      if ((uVar4 >> 0xe & 1) != 0) goto LAB_010c3f30;
LAB_010c3f40:
                      uVar9 = param_2 - 10;
                      if (((uint)(10 < (short)param_2) & (uVar17 & 0x100) >> 8) == 0) {
                        uVar9 = param_2;
                      }
                      uVar23 = (ulong)uVar9;
                    }
                    else {
                      iVar18 = 0x28;
                      uVar24 = uVar23;
                      if (0xff < uVar17) {
                        do {
                          uVar23 = uVar24 >> 4;
                          iVar18 = iVar18 + 0x28;
                          bVar7 = 0xfff < uVar24;
                          uVar24 = uVar23;
                        } while (bVar7);
                      }
                      uVar24 = uVar23;
                      if (0xf < uVar23) {
                        do {
                          uVar23 = uVar24 >> 1;
                          iVar18 = iVar18 + 10;
                          bVar7 = 0x1f < uVar24;
                          uVar24 = uVar23;
                        } while (bVar7);
                      }
LAB_010c3f10:
                      iVar18 = iVar18 + (uint)*(ushort *)
                                               ("0123456789:;<=>?`abcdefghijklmno" +
                                               (uVar23 & 7) * 2 + 0x20) + -0x4c;
                      uVar4 = *(ushort *)((long)param_1 + 0x3c);
                      uVar17 = (uint)uVar4;
                      if ((uVar4 >> 0xe & 1) == 0) goto LAB_010c3f40;
LAB_010c3f30:
                      uVar17 = (uint)uVar4;
                      uVar23 = (ulong)*(short *)((long)param_1 + 0x3e);
                      if ((short)param_2 <= *(short *)((long)param_1 + 0x3e)) goto LAB_010c3f40;
                    }
                    if ((short)uVar23 < 0xb) {
                      iVar36 = 0;
                    }
                    else {
                      uVar25 = uVar23 & 0xffff;
                      iVar36 = 0x28;
                      uVar24 = uVar25;
                      if (0xff < ((uint)uVar23 & 0xffff)) {
                        do {
                          uVar25 = uVar24 >> 4;
                          iVar36 = iVar36 + 0x28;
                          bVar7 = 0xfff < uVar24;
                          uVar24 = uVar25;
                        } while (bVar7);
                      }
                      uVar23 = uVar25;
                      if (0xf < uVar25) {
                        do {
                          uVar25 = uVar23 >> 1;
                          iVar36 = iVar36 + 10;
                          bVar7 = 0x1f < uVar23;
                          uVar23 = uVar25;
                        } while (bVar7);
                      }
                      iVar36 = iVar36 + (uint)*(ushort *)
                                               ("0123456789:;<=>?`abcdefghijklmno" +
                                               (uVar25 & 7) * 2 + 0x20) + -0x2b;
                    }
                    uVar17 = param_2 + 0x10 + iVar18 + iVar36;
                    *(short *)((long)local_a0 + (uVar42 & 0xff) * 2) = (short)uVar17;
                  }
                  iVar18 = (int)sVar34;
                  sVar6 = (short)uVar17;
                  iVar36 = (int)sVar6;
                  if (iVar18 < iVar36) {
                    if (iVar36 <= iVar18 + 0x31) {
                      if (iVar18 + 0x1f < iVar36) {
                        uVar35 = uVar17 + 1;
                      }
                      else {
                        uVar35 = uVar17 + (byte)sqlite3LogEstAdd_x[(long)sVar6 - (long)sVar34];
                      }
                      goto LAB_010c4070;
                    }
                    uVar35 = uVar17 + 5;
                  }
                  else {
                    if (iVar18 <= iVar36 + 0x31) {
                      if (iVar36 + 0x1f < iVar18) {
                        uVar35 = uVar35 + 1;
                      }
                      else {
                        uVar35 = uVar35 + (byte)sqlite3LogEstAdd_x[(long)sVar34 - (long)sVar6];
                      }
                    }
LAB_010c4070:
                    uVar35 = uVar35 + 5;
                  }
                }
                sVar30 = sVar30 + sVar1;
                sVar1 = (short)uVar35;
                if (0 < (int)uVar33) {
                  puVar41 = puVar29;
                  uVar17 = uVar33;
                  do {
                    if ((*puVar41 == (uVar44 | uVar43)) &&
                       (((*(byte *)((long)puVar41 + 0x16) ^ uVar10) >> 7 & 1) == 0)) {
                      if ((short)*(ushort *)((long)puVar41 + 0x12) < sVar1) goto LAB_010c3c6c;
                      if ((uint)*(ushort *)((long)puVar41 + 0x12) == (uVar35 & 0xffff)) {
                        if (((short)puVar41[2] < sVar30) ||
                           (((short)puVar41[2] == sVar30 &&
                            (*(short *)((long)puVar41 + 0x14) <= sVar34)))) goto LAB_010c3c6c;
                      }
                      else {
                        uVar14 = uVar13;
                      }
                      goto LAB_010c4114;
                    }
                    uVar17 = uVar17 - 1;
                    puVar41 = puVar41 + 4;
                  } while (uVar17 != 0);
                }
                uVar17 = uVar33;
                if (((int)uVar33 < (int)uVar20) ||
                   ((sVar1 <= (short)uVar31 &&
                    ((uVar17 = uVar14, (uVar35 & 0xffff) != (uVar31 & 0xffff) || (sVar34 < sVar27)))
                    ))) {
                  if ((int)uVar33 < (int)uVar20) {
                    uVar33 = uVar33 + 1;
                  }
                  puVar41 = puVar29 + (long)(int)uVar17 * 4;
LAB_010c4114:
                  uVar42 = *puVar39;
                  uVar43 = puVar32[1];
                  *(short *)(puVar41 + 2) = sVar30;
                  *(short *)((long)puVar41 + 0x12) = sVar1;
                  *puVar41 = uVar43 | uVar42;
                  *(short *)((long)puVar41 + 0x14) = sVar34;
                  *(char *)((long)puVar41 + 0x16) = (char)uVar10;
                  puVar41[1] = local_68;
                  memcpyFast((____u8)puVar41[3],(____const_u8)puVar39[3],local_70 << 3);
                  *(ulong **)(puVar41[3] + local_70 * 8) = puVar32;
                  if ((int)uVar20 <= (int)uVar33) {
                    uVar13 = 0;
                    uVar14 = 0;
                    uVar31 = (uint)*(ushort *)((long)puVar29 + 0x12);
                    sVar27 = (short)puVar29[2];
                    if (1 < bVar2) {
                      uVar10 = 1;
                      psVar21 = (short *)((long)puVar29 + 0x34);
                      do {
                        uVar4 = psVar21[-1];
                        if ((int)(short)uVar31 < (int)(short)uVar4) {
                          sVar27 = *psVar21;
LAB_010c4198:
                          uVar31 = (int)(short)uVar4;
                          uVar14 = uVar10;
                          uVar13 = uVar10;
                        }
                        else if ((uint)uVar4 == (uVar31 & 0xffff)) {
                          if (sVar27 < *psVar21) {
                            sVar27 = *psVar21;
                            goto LAB_010c4198;
                          }
                        }
                        uVar10 = uVar10 + 1;
                        psVar21 = psVar21 + 0x10;
                      } while (uVar16 != uVar10);
                    }
                  }
                }
              }
LAB_010c3c6c:
            }
            uVar47 = uVar47 + 1;
            puVar39 = puVar39 + 4;
          } while (uVar47 != uVar45);
        }
        uVar45 = uVar33;
        local_70 = local_70 + 1;
        puVar39 = puVar28;
        puVar28 = puVar29;
      } while (local_70 != uVar40);
      if (uVar45 == 0) {
        sqlite3ErrorMsg(plVar46,"no query solution");
        if (lVar38 != 0) {
          if (*(long *)(lVar38 + 0x2f8) != 0) goto LAB_010c445c;
          if (puVar12 < *(ulong **)(lVar38 + 0x1e8)) {
            if (*(ulong **)(lVar38 + 0x1d8) <= puVar12) {
              *puVar12 = *(ulong *)(lVar38 + 0x1d0);
              *(ulong **)(lVar38 + 0x1d0) = puVar12;
              return;
            }
            if (*(ulong **)(lVar38 + 0x1e0) <= puVar12) {
              *puVar12 = *(ulong *)(lVar38 + 0x1c0);
              *(ulong **)(lVar38 + 0x1c0) = puVar12;
              return;
            }
          }
        }
        if (sqlite3Config != 0) {
          iVar11 = (*DAT_01118580)(puVar12);
          sqlite3Stat = sqlite3Stat - iVar11;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        goto LAB_010c45bc;
      }
      if (1 < (int)uVar45) {
        lVar22 = (ulong)uVar45 - 1;
        puVar39 = puVar29;
        do {
          puVar29 = puVar39 + 4;
          if (*(short *)((long)puVar28 + 0x12) <= *(short *)((long)puVar39 + 0x32)) {
            puVar29 = puVar28;
          }
          lVar22 = lVar22 + -1;
          puVar28 = puVar29;
          puVar39 = puVar39 + 4;
        } while (lVar22 != 0);
      }
      lVar22 = param_1[1];
      plVar46 = param_1 + 0x75;
      plVar19 = (long *)puVar29[3];
      uVar42 = uVar40;
      do {
        lVar26 = *plVar19;
        uVar42 = uVar42 - 1;
        *plVar46 = lVar26;
        bVar3 = *(byte *)(lVar26 + 0x10);
        *(byte *)((long)plVar46 + -0x1c) = bVar3;
        *(undefined4 *)((long)plVar46 + -0x4c) =
             *(undefined4 *)(lVar22 + (ulong)bVar3 * 0x70 + 0x48);
        plVar46 = plVar46 + 0xc;
        plVar19 = plVar19 + 1;
      } while (uVar42 != 0);
    }
  }
  if (((((*(ushort *)((long)param_1 + 0x3c) & 0x180) == 0x100) && ((param_2 & 0xffff) != 0)) &&
      (*(char *)((long)param_1 + 0x43) == '\0')) &&
     (cVar8 = wherePathSatisfiesOrderBy
                        (param_1,param_1[3],puVar29,0x80,uVar40 - 1,
                         *(undefined8 *)(puVar29[3] + (uVar40 - 1) * 8),&local_68),
     *(int *)param_1[3] == (int)cVar8)) {
    *(undefined1 *)((long)param_1 + 0x43) = 2;
  }
  bVar3 = *(byte *)((long)param_1 + 0x44);
  piVar15 = (int *)param_1[2];
  *(byte *)((long)param_1 + 0x44) = bVar3 & 0xfb;
  if (piVar15 != (int *)0x0) {
    uVar4 = *(ushort *)((long)param_1 + 0x3c);
    uVar20 = (uint)uVar4;
    cVar8 = *(char *)((long)puVar29 + 0x16);
    if ((uVar4 >> 7 & 1) == 0) {
      *(char *)((long)param_1 + 0x41) = cVar8;
      param_1[0xc] = puVar29[1];
      if (cVar8 < '\x01') {
        *(undefined1 *)((long)param_1 + 0x41) = 0;
        if (bVar2 != 0) {
          lVar22 = *(long *)(puVar29[3] + (ulong)uVar5 * 8);
          uVar16 = *(uint *)(lVar22 + 0x28);
          if (((uVar16 >> 0xc & 1) == 0) && ((uVar16 & 0x104) != 0x104)) {
            local_68 = 0;
            cVar8 = wherePathSatisfiesOrderBy(param_1,piVar15,puVar29,0x800,uVar5,lVar22,&local_68);
            piVar15 = (int *)param_1[2];
            if (*piVar15 == (int)cVar8) {
              param_1[0xc] = local_68;
              *(byte *)((long)param_1 + 0x44) = *(byte *)((long)param_1 + 0x44) | 4;
            }
            uVar20 = (uint)*(ushort *)((long)param_1 + 0x3c);
          }
        }
      }
      else if (((cVar8 == '\x01') && ((uVar4 & 3) != 0)) && (bVar2 != 0)) {
        *(byte *)((long)param_1 + 0x44) = bVar3 | 4;
      }
    }
    else if (*piVar15 == (int)cVar8) {
      *(undefined1 *)((long)param_1 + 0x43) = 2;
    }
    if ((((uVar20 >> 9 & 1) != 0) && (bVar2 != 0)) &&
       (*piVar15 == (int)*(char *)((long)param_1 + 0x41))) {
      local_68 = 0;
      cVar8 = wherePathSatisfiesOrderBy
                        (param_1,piVar15,puVar29,0,uVar5,
                         *(undefined8 *)(puVar29[3] + (ulong)uVar5 * 8),&local_68);
      if (*(int *)param_1[2] == (int)cVar8) {
        param_1[0xc] = local_68;
        *(byte *)((long)param_1 + 0x44) = *(byte *)((long)param_1 + 0x44) | 8;
      }
    }
  }
  *(short *)((long)param_1 + 0x46) = (short)puVar29[2];
  if (lVar38 != 0) {
    if (*(long *)(lVar38 + 0x2f8) != 0) {
LAB_010c445c:
      measureAllocationSize(lVar38,puVar12);
      return;
    }
    if (puVar12 < *(ulong **)(lVar38 + 0x1e8)) {
      if (*(ulong **)(lVar38 + 0x1d8) <= puVar12) {
        *puVar12 = *(ulong *)(lVar38 + 0x1d0);
        *(ulong **)(lVar38 + 0x1d0) = puVar12;
        return;
      }
      if (*(ulong **)(lVar38 + 0x1e0) <= puVar12) {
        *puVar12 = *(ulong *)(lVar38 + 0x1c0);
        *(ulong **)(lVar38 + 0x1c0) = puVar12;
        return;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar11 = (*DAT_01118580)(puVar12);
    sqlite3Stat = sqlite3Stat - iVar11;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
LAB_010c45bc:
                    /* WARNING: Could not recover jumptable at 0x010c45d8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(puVar12);
  return;
}

