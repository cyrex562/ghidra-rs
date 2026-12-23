
void replaceFunc(long *param_1,undefined8 param_2,long *param_3)

{
  bool bVar1;
  uint uVar2;
  u8 uVar3;
  ushort uVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  c_int cVar9;
  int *piVar10;
  long lVar11;
  long lVar12;
  int iVar13;
  long lVar14;
  undefined8 uVar15;
  undefined8 *puVar16;
  undefined8 *puVar17;
  u8 *vr;
  int iVar18;
  ____const_u8 src;
  long lVar19;
  int iVar20;
  undefined8 uVar21;
  long local_88;
  uint local_7c;
  int local_78;
  
  lVar14 = *param_3;
  if (lVar14 != 0) {
    lVar19 = *(long *)(*param_1 + 0x28);
    if ((((*(ushort *)(lVar14 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
      lVar14 = *(long *)(lVar14 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar14 + 8) & 1) != 0) {
        return;
      }
      lVar14 = valueToText(lVar14,1);
    }
    if (lVar14 != 0) {
      piVar10 = (int *)*param_3;
      uVar4 = *(ushort *)(piVar10 + 2);
      if (((uVar4 >> 1 & 1) == 0) || (*(char *)((long)piVar10 + 10) != '\x01')) {
        if ((uVar4 >> 4 & 1) == 0) {
          if ((uVar4 & 1) == 0) {
            uVar7 = valueBytes(piVar10,1);
            lVar11 = param_3[1];
          }
          else {
            uVar7 = 0;
            lVar11 = param_3[1];
          }
        }
        else {
          uVar7 = piVar10[3];
          if ((uVar4 >> 0xe & 1) != 0) {
            uVar7 = *piVar10 + uVar7;
          }
          lVar11 = param_3[1];
        }
      }
      else {
        uVar7 = piVar10[3];
        lVar11 = param_3[1];
      }
      if (lVar11 != 0) {
        if ((((*(ushort *)(lVar11 + 8) ^ 0xffff) & 0x202) == 0) &&
           (*(char *)(lVar11 + 10) == '\x01')) {
          vr = *(u8 **)(lVar11 + 0x10);
        }
        else {
          if ((*(ushort *)(lVar11 + 8) & 1) != 0) {
            return;
          }
          vr = (u8 *)valueToText(lVar11,1);
        }
        if (vr != (u8 *)0x0) {
          if (*vr == 0) {
            puVar16 = (undefined8 *)*param_1;
            puVar17 = (undefined8 *)*param_3;
            if ((*(ushort *)(puVar16 + 1) & 0x2400) != 0) {
              vdbeMemClearExternAndSetNull(puVar16);
            }
            uVar21 = *puVar17;
            uVar15 = puVar17[2];
            puVar16[1] = puVar17[1];
            *puVar16 = uVar21;
            uVar5 = *(ushort *)(puVar16 + 1);
            puVar16[2] = uVar15;
            uVar4 = uVar5 & 0xfbff;
            *(ushort *)(puVar16 + 1) = uVar4;
            if (((uVar5 & 0x12) != 0) && ((*(ushort *)(puVar17 + 1) >> 0xb & 1) == 0)) {
              *(ushort *)(puVar16 + 1) = uVar4 | 0x1000;
              sqlite3VdbeMemMakeWriteable(puVar16);
              return;
            }
          }
          else {
            piVar10 = (int *)param_3[1];
            uVar4 = *(ushort *)(piVar10 + 2);
            if (((uVar4 >> 1 & 1) == 0) || (*(char *)((long)piVar10 + 10) != '\x01')) {
              if ((uVar4 >> 4 & 1) == 0) {
                if ((uVar4 & 1) == 0) {
                  iVar8 = valueBytes(piVar10,1);
                }
                else {
                  iVar8 = 0;
                }
              }
              else {
                iVar8 = piVar10[3];
                if ((uVar4 >> 0xe & 1) != 0) {
                  iVar8 = *piVar10 + iVar8;
                }
              }
            }
            else {
              iVar8 = piVar10[3];
            }
            lVar11 = param_3[2];
            if (lVar11 != 0) {
              if ((((*(ushort *)(lVar11 + 8) ^ 0xffff) & 0x202) == 0) &&
                 (*(char *)(lVar11 + 10) == '\x01')) {
                src = *(____const_u8 *)(lVar11 + 0x10);
              }
              else {
                if ((*(ushort *)(lVar11 + 8) & 1) != 0) {
                  return;
                }
                src = (____const_u8)valueToText(lVar11,1);
              }
              if (src != (____const_u8)0x0) {
                piVar10 = (int *)param_3[2];
                uVar4 = *(ushort *)(piVar10 + 2);
                if (((uVar4 >> 1 & 1) == 0) || (*(char *)((long)piVar10 + 10) != '\x01')) {
                  if ((uVar4 >> 4 & 1) == 0) {
                    if ((uVar4 & 1) == 0) {
                      local_78 = valueBytes(piVar10,1);
                    }
                    else {
                      local_78 = 0;
                    }
                  }
                  else {
                    local_78 = piVar10[3];
                    if ((uVar4 >> 0xe & 1) != 0) {
                      local_78 = *piVar10 + local_78;
                    }
                  }
                }
                else {
                  local_78 = piVar10[3];
                }
                local_88 = (long)(int)(uVar7 + 1);
                lVar11 = contextMalloc(param_1,local_88);
                if (lVar11 != 0) {
                  if ((int)(uVar7 - iVar8) < 0) {
                    iVar13 = 0;
                    iVar18 = 0;
                  }
                  else {
                    iVar18 = 0;
                    local_7c = 0;
                    iVar20 = 0;
                    do {
                      uVar3 = *(u8 *)(lVar14 + iVar20);
                      if ((uVar3 == *vr) &&
                         (cVar9 = bcmp((u8 *)(lVar14 + iVar20),vr,(long)iVar8), cVar9 == 0)) {
                        if (iVar8 < local_78) {
                          local_88 = local_88 + (ulong)(uint)(local_78 - iVar8);
                          if ((long)*(int *)(lVar19 + 0x88) < local_88 + -1) {
                            sqlite3_result_error_toobig(param_1);
LAB_010eb480:
                            sqlite3_free(lVar11);
                            return;
                          }
                          uVar2 = local_7c + 1;
                          uVar6 = uVar2 & local_7c;
                          local_7c = uVar2;
                          if (uVar6 != 0) goto LAB_010eb3dc;
                          lVar12 = sqlite3Realloc(lVar11,local_88 + (int)~uVar7 +
                                                         (long)(int)local_88);
                          if (lVar12 == 0) {
                            sqlite3_result_error_nomem(param_1);
                            goto LAB_010eb480;
                          }
                        }
                        else {
LAB_010eb3dc:
                          lVar12 = lVar11;
                        }
                        lVar11 = lVar12;
                        memcpyFast((____u8)(lVar11 + iVar18),src,(long)local_78);
                        iVar20 = iVar8 + -1 + iVar20;
                        iVar18 = iVar18 + local_78;
                      }
                      else {
                        *(u8 *)(lVar11 + iVar18) = uVar3;
                        iVar18 = iVar18 + 1;
                      }
                      iVar13 = iVar20 + 1;
                      bVar1 = iVar20 < (int)(uVar7 - iVar8);
                      iVar20 = iVar13;
                    } while (bVar1);
                  }
                  memcpyFast((____u8)(lVar11 + iVar18),(____const_u8)(lVar14 + iVar13),
                             (long)(int)(uVar7 - iVar13));
                  lVar14 = (long)iVar18 + (long)(int)(uVar7 - iVar13);
                  *(undefined1 *)(lVar11 + lVar14) = 0;
                  setResultStrOrError(param_1,lVar11,lVar14,1,sqlite3_free);
                  return;
                }
              }
            }
          }
        }
      }
    }
  }
  return;
}

