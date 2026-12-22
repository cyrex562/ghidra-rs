
void wherePathSolver_isra_0(long *param_1,short param_2)

{
  long *plVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  ulong uVar4;
  byte bVar5;
  byte bVar6;
  char cVar7;
  short sVar8;
  short sVar9;
  undefined1 (*pauVar10) [16];
  undefined1 (*pauVar11) [16];
  undefined8 *puVar12;
  long lVar13;
  undefined1 (*pauVar14) [16];
  void *pvVar15;
  byte bVar16;
  short sVar17;
  ushort uVar18;
  uint uVar19;
  uint uVar20;
  ulong uVar21;
  long *plVar22;
  int iVar23;
  int iVar24;
  undefined1 (*pauVar25) [16];
  ulong uVar26;
  undefined4 *puVar27;
  ulong uVar28;
  undefined1 (*pauVar29) [16];
  ushort uVar30;
  undefined8 *puVar31;
  short *psVar32;
  int *piVar33;
  long lVar34;
  ulong uVar35;
  undefined1 (*pauVar36) [16];
  short sVar37;
  int iVar38;
  ulong *puVar39;
  long in_FS_OFFSET;
  byte bVar40;
  int local_c0;
  int local_bc;
  short local_ae;
  short local_96;
  int local_94;
  undefined1 (*local_90) [16];
  long local_48;
  long local_40;
  
  bVar40 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puVar2 = (undefined8 *)*param_1;
  uVar3 = *puVar2;
  bVar6 = *(byte *)(param_1 + 8);
  uVar19 = (uint)bVar6;
  if (bVar6 < 2) {
    local_c0 = 1;
  }
  else {
    local_c0 = 10;
    if (bVar6 == 2) {
      local_c0 = 5;
    }
  }
  if (((int *)param_1[2] == (int *)0x0) || (param_2 == 0)) {
    local_bc = 0;
    iVar38 = 0;
  }
  else {
    local_bc = *(int *)param_1[2];
    iVar38 = local_bc * 2;
  }
  uVar28 = (ulong)uVar19;
  pauVar10 = (undefined1 (*) [16])
             sqlite3DbMallocRawNN(uVar3,(long)(int)(local_c0 * (uVar19 + 4) * 0x10 + iVar38));
  if (pauVar10 == (undefined1 (*) [16])0x0) {
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      return;
    }
    goto LAB_00441494;
  }
  lVar34 = uVar28 * 8;
  local_90 = pauVar10 + (long)local_c0 * 2;
  *local_90 = (undefined1  [16])0x0;
  local_90[1] = (undefined1  [16])0x0;
  pauVar14 = pauVar10;
  pauVar25 = local_90 + (long)local_c0 * 2;
  do {
    *(undefined1 (**) [16])(pauVar14[1] + 8) = pauVar25;
    pauVar14 = pauVar14 + 2;
    pauVar25 = (undefined1 (*) [16])(*pauVar25 + lVar34);
  } while (pauVar14 != pauVar10 + (ulong)(uint)(local_c0 * 2) * 2);
  if (local_bc == 0) {
    uVar20 = *(uint *)(puVar2 + 0x17);
    if (0x30 < uVar20) {
      uVar20 = 0x30;
    }
    pvVar15 = (void *)0x0;
    *(short *)local_90[1] = (short)uVar20;
    if (uVar19 != 0) goto LAB_00440c42;
  }
  else {
    pvVar15 = memset(local_90[(long)local_c0 * 2] + (int)(local_c0 * 2 - 1) * lVar34 + lVar34,0,
                     (long)local_bc * 2);
    uVar20 = *(uint *)(puVar2 + 0x17);
    if (0x30 < uVar20) {
      uVar20 = 0x30;
    }
    *(short *)local_90[1] = (short)uVar20;
    if (uVar19 != 0) {
      local_90[1][6] = 0xff;
LAB_00440c42:
      local_96 = 0;
      lVar34 = 0;
      local_ae = 0;
      local_94 = 0;
      iVar38 = 1;
      pauVar14 = local_90;
      local_90 = pauVar10;
      while (pauVar25 = pauVar14, iVar38 != 0) {
        uVar35 = 0;
        pauVar14 = pauVar25;
        pauVar36 = local_90;
        do {
          puVar39 = (ulong *)param_1[10];
          if (puVar39 != (ulong *)0x0) {
            do {
              uVar21 = *(ulong *)*pauVar14;
              bVar5 = pauVar14[1][6];
              local_48 = 0;
              if ((((~uVar21 & *puVar39) != 0) || (uVar4 = puVar39[1], (uVar21 & uVar4) != 0)) ||
                 ((sVar37 = *(short *)pauVar14[1], (*(byte *)((long)puVar39 + 0x29) & 0x40) != 0 &&
                  (sVar37 < 3)))) goto LAB_00440d00;
              sVar8 = sqlite3LogEstAdd((int)*(short *)((long)puVar39 + 0x12),
                                       (int)(short)(*(short *)((long)puVar39 + 0x14) + sVar37));
              sVar8 = sqlite3LogEstAdd((int)sVar8,(int)*(short *)(pauVar14[1] + 4));
              sVar37 = sVar37 + *(short *)((long)puVar39 + 0x16);
              if ((char)bVar5 < '\0') {
                bVar5 = wherePathSatisfiesOrderBy
                                  (param_1,param_1[2],pauVar14,*(undefined2 *)((long)param_1 + 0x3c)
                                   ,(int)lVar34,puVar39,&local_48);
                uVar35 = uVar35 & 0xffffffff;
                if (-1 < (char)bVar5) goto LAB_00440d87;
LAB_00440f64:
                sVar17 = sVar8 + -2;
                sVar9 = sVar8;
                if ((int)uVar35 == 0) {
                  iVar24 = 0;
                  goto LAB_00440f80;
                }
LAB_00440dca:
                iVar24 = (int)uVar35;
                iVar23 = 0;
                pauVar29 = pauVar36 + (long)iVar24 * 2;
                pauVar11 = pauVar36;
                do {
                  if (((uVar21 | uVar4) == *(ulong *)*pauVar11) &&
                     (-1 < (char)(bVar5 ^ pauVar11[1][6]))) {
                    pauVar29 = pauVar11;
                    break;
                  }
                  pauVar11 = pauVar11 + 2;
                  iVar23 = iVar23 + 1;
                } while (pauVar11 != pauVar29);
                if (iVar24 <= iVar23) {
                  if (iVar24 < local_c0) goto LAB_00440f80;
                  if ((local_ae < sVar9) || ((sVar9 == local_ae && (local_96 <= sVar17))))
                  goto LAB_00440d00;
                  iVar24 = local_94;
                  goto LAB_00440e2f;
                }
                if ((sVar9 <= *(short *)(pauVar29[1] + 2)) &&
                   ((sVar9 != *(short *)(pauVar29[1] + 2) ||
                    ((sVar37 <= *(short *)pauVar29[1] &&
                     ((sVar37 != *(short *)pauVar29[1] || (sVar17 < *(short *)(pauVar29[1] + 4))))))
                    ))) goto LAB_00440e36;
              }
              else {
                local_48 = *(long *)(*pauVar14 + 8);
LAB_00440d87:
                if (local_bc <= (char)bVar5) goto LAB_00440f64;
                psVar32 = (short *)((long)pvVar15 + (long)(char)bVar5 * 2);
                sVar9 = *psVar32;
                if (sVar9 == 0) {
                  iVar24 = (local_bc - (char)bVar5) * 100;
                  sVar9 = sqlite3LogEst((long)(iVar24 / local_bc),psVar32,
                                        (long)iVar24 % (long)local_bc & 0xffffffff);
                  sVar9 = sVar9 + param_2 + -0x32;
                  if ((((*(ushort *)((long)param_1 + 0x3c) & 0x4000) == 0) ||
                      (sVar17 = *(short *)((long)param_1 + 0x3e), param_2 <= sVar17)) &&
                     (sVar17 = param_2, (*(ushort *)((long)param_1 + 0x3c) & 0x100) != 0)) {
                    if (10 < param_2) {
                      sVar17 = param_2 + -10;
                      goto joined_r0x004410c5;
                    }
                  }
                  else {
joined_r0x004410c5:
                    if (10 < sVar17) {
                      uVar26 = (ulong)sVar17;
                      lVar13 = 0x3f;
                      if (uVar26 != 0) {
                        for (; uVar26 >> lVar13 == 0; lVar13 = lVar13 + -1) {
                        }
                      }
                      bVar16 = (char)lVar13 - 3;
                      sVar9 = sVar9 + -3 + (ushort)bVar16 * 10 +
                              *(short *)(a_58 + (ulong)((uint)(uVar26 >> (bVar16 & 0x3f)) & 7) * 2);
                    }
                  }
                  *psVar32 = sVar9;
                }
                sVar9 = sqlite3LogEstAdd((int)sVar8,(int)sVar9);
                iVar24 = 0;
                sVar9 = sVar9 + 5;
                sVar17 = sVar8;
                if ((int)uVar35 != 0) goto LAB_00440dca;
LAB_00440f80:
                uVar35 = (ulong)(iVar24 + 1);
LAB_00440e2f:
                pauVar29 = pauVar36 + (long)iVar24 * 2;
LAB_00440e36:
                uVar21 = *(ulong *)*pauVar14;
                uVar4 = puVar39[1];
                *(short *)(pauVar29[1] + 4) = sVar17;
                pauVar29[1][6] = bVar5;
                puVar12 = *(undefined8 **)(pauVar29[1] + 8);
                puVar31 = *(undefined8 **)(pauVar14[1] + 8);
                *(short *)pauVar29[1] = sVar37;
                *(short *)(pauVar29[1] + 2) = sVar9;
                *(ulong *)*pauVar29 = uVar21 | uVar4;
                *(long *)(*pauVar29 + 8) = local_48;
                uVar20 = (uint)(lVar34 * 8);
                if (uVar20 < 8) {
                  if (uVar20 != 0) {
                    *(undefined1 *)puVar12 = *(undefined1 *)puVar31;
                    puVar12 = *(undefined8 **)(pauVar29[1] + 8);
                  }
                }
                else {
                  *puVar12 = *puVar31;
                  uVar21 = lVar34 * 8 & 0xffffffff;
                  *(undefined8 *)((long)puVar12 + (uVar21 - 8)) =
                       *(undefined8 *)((long)puVar31 + (uVar21 - 8));
                  lVar13 = (long)puVar12 - (long)((ulong)(puVar12 + 1) & 0xfffffffffffffff8);
                  puVar31 = (undefined8 *)((long)puVar31 - lVar13);
                  puVar12 = (undefined8 *)((ulong)(puVar12 + 1) & 0xfffffffffffffff8);
                  for (uVar21 = (ulong)(uVar20 + (int)lVar13 >> 3); uVar21 != 0; uVar21 = uVar21 - 1
                      ) {
                    *puVar12 = *puVar31;
                    puVar31 = puVar31 + (ulong)bVar40 * -2 + 1;
                    puVar12 = puVar12 + (ulong)bVar40 * -2 + 1;
                  }
                  puVar12 = *(undefined8 **)(pauVar29[1] + 8);
                }
                puVar12[lVar34] = puVar39;
                if (local_c0 <= (int)uVar35) {
                  local_ae = *(short *)(pauVar36[1] + 2);
                  local_96 = *(short *)pauVar36[1];
                  if (local_c0 == 1) {
                    local_94 = 0;
                  }
                  else {
                    local_94 = 0;
                    iVar24 = 1;
                    pauVar11 = pauVar36;
                    do {
                      sVar37 = *(short *)(pauVar11[3] + 2);
                      if (local_ae < sVar37) {
                        local_96 = *(short *)(pauVar11[3] + 4);
                        local_ae = sVar37;
                        local_94 = iVar24;
                      }
                      else if (sVar37 == local_ae) {
                        if (local_96 < *(short *)(pauVar11[3] + 4)) {
                          local_96 = *(short *)(pauVar11[3] + 4);
                          local_ae = sVar37;
                          local_94 = iVar24;
                        }
                      }
                      iVar24 = iVar24 + 1;
                      pauVar11 = pauVar11 + 2;
                    } while (local_c0 != iVar24);
                  }
                }
              }
LAB_00440d00:
              puVar39 = (ulong *)puVar39[8];
            } while (puVar39 != (ulong *)0x0);
            uVar35 = uVar35 & 0xffffffff;
          }
          pauVar14 = pauVar14 + 2;
        } while (pauVar14 != pauVar25 + (long)iVar38 * 2);
        iVar38 = (int)uVar35;
        lVar34 = lVar34 + 1;
        if ((int)uVar19 <= (int)lVar34) {
          if (iVar38 != 0) {
            if (iVar38 != 1) {
              pauVar14 = local_90 + 2;
              pauVar25 = local_90 + (ulong)(iVar38 - 2) * 2 + 4;
              do {
                if (*(short *)(pauVar14[1] + 2) < *(short *)(local_90[1] + 2)) {
                  local_90 = pauVar14;
                }
                pauVar14 = pauVar14 + 2;
              } while (pauVar25 != pauVar14);
            }
            lVar34 = param_1[1];
            plVar22 = *(long **)(local_90[1] + 8);
            plVar1 = plVar22 + uVar28;
            puVar27 = (undefined4 *)((long)param_1 + 0x35c);
            do {
              lVar13 = *plVar22;
              plVar22 = plVar22 + 1;
              *(long *)(puVar27 + 0x13) = lVar13;
              bVar40 = *(byte *)(lVar13 + 0x10);
              *(byte *)(puVar27 + 0xc) = bVar40;
              *puVar27 = *(undefined4 *)(lVar34 + 0x48 + (ulong)bVar40 * 0x70);
              puVar27 = puVar27 + 0x18;
            } while (plVar22 != plVar1);
            goto LAB_00441198;
          }
          goto LAB_0044146c;
        }
        pauVar14 = local_90;
        local_90 = pauVar25;
      }
      do {
        if ((int)uVar19 <= (int)lVar34 + 1) break;
        lVar34 = lVar34 + 2;
      } while ((int)lVar34 < (int)uVar19);
LAB_0044146c:
      sqlite3ErrorMsg(puVar2,"no query solution");
      if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) goto LAB_00441494;
      goto LAB_00441238;
    }
    local_90[1][6] = (undefined1)local_bc;
  }
LAB_00441198:
  uVar30 = (ushort)bVar6;
  if (((((*(ushort *)((long)param_1 + 0x3c) & 0x180) == 0x100) &&
       (*(char *)((long)param_1 + 0x43) == '\0')) && (param_2 != 0)) &&
     (cVar7 = wherePathSatisfiesOrderBy
                        (param_1,param_1[3],local_90,0x80,uVar30 - 1,
                         *(undefined8 *)(*(long *)(local_90[1] + 8) + -8 + uVar28 * 8),&local_48),
     (int)cVar7 == *(int *)param_1[3])) {
    *(undefined1 *)((long)param_1 + 0x43) = 2;
  }
  piVar33 = (int *)param_1[2];
  bVar6 = *(byte *)((long)param_1 + 0x44) & 0xfb;
  *(byte *)((long)param_1 + 0x44) = bVar6;
  if (piVar33 != (int *)0x0) {
    uVar18 = *(ushort *)((long)param_1 + 0x3c);
    cVar7 = local_90[1][6];
    if ((uVar18 & 0x80) == 0) {
      *(char *)((long)param_1 + 0x41) = cVar7;
      param_1[0xc] = *(long *)(*local_90 + 8);
      if (cVar7 < '\x01') {
        *(undefined1 *)((long)param_1 + 0x41) = 0;
        if (uVar19 == 0) goto LAB_0044120f;
        lVar34 = *(long *)(*(long *)(local_90[1] + 8) + -8 + uVar28 * 8);
        uVar20 = *(uint *)(lVar34 + 0x28);
        if (((uVar20 & 0x1000) == 0) && ((~uVar20 & 0x104) != 0)) {
          local_48 = 0;
          cVar7 = wherePathSatisfiesOrderBy
                            (param_1,piVar33,local_90,0x800,uVar30 - 1,lVar34,&local_48);
          piVar33 = (int *)param_1[2];
          if ((int)cVar7 == *piVar33) {
            *(byte *)((long)param_1 + 0x44) = *(byte *)((long)param_1 + 0x44) | 4;
            param_1[0xc] = local_48;
          }
          uVar18 = *(ushort *)((long)param_1 + 0x3c);
        }
      }
      else if (((uVar19 != 0) && (cVar7 == '\x01')) && ((uVar18 & 3) != 0)) {
        *(byte *)((long)param_1 + 0x44) = bVar6 | 4;
      }
    }
    else if ((int)cVar7 == *piVar33) {
      *(undefined1 *)((long)param_1 + 0x43) = 2;
    }
    if ((((uVar18 & 0x200) != 0) && ((int)*(char *)((long)param_1 + 0x41) == *piVar33)) &&
       (uVar19 != 0)) {
      local_48 = 0;
      cVar7 = wherePathSatisfiesOrderBy
                        (param_1,piVar33,local_90,0,uVar30 - 1,
                         *(undefined8 *)(*(long *)(local_90[1] + 8) + -8 + uVar28 * 8),&local_48);
      if ((int)cVar7 == *(int *)param_1[2]) {
        *(byte *)((long)param_1 + 0x44) = *(byte *)((long)param_1 + 0x44) | 8;
        param_1[0xc] = local_48;
      }
    }
  }
LAB_0044120f:
  *(undefined2 *)((long)param_1 + 0x46) = *(undefined2 *)local_90[1];
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
LAB_00441494:
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
LAB_00441238:
  sqlite3DbFreeNN(uVar3,pauVar10);
  return;
}

