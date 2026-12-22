
int sqlite3_exec(long param_1,byte *param_2,code *param_3,undefined8 param_4,long *param_5)

{
  int *piVar1;
  byte *pbVar2;
  byte bVar3;
  char cVar4;
  ushort uVar5;
  long lVar6;
  bool bVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  undefined4 uVar11;
  undefined8 uVar12;
  long lVar13;
  long *plVar14;
  long lVar15;
  long *plVar16;
  long *plVar17;
  long *plVar18;
  uint uVar19;
  uint uVar20;
  ulong uVar21;
  undefined2 uVar22;
  long lVar23;
  long *plVar24;
  long lVar25;
  long in_FS_OFFSET;
  undefined8 uStack_b0;
  int local_7c;
  byte *local_50;
  long *local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_48 = (long *)0x0;
  uStack_b0 = 0x490842;
  uVar8 = sqlite3SafetyCheckOk();
  if (uVar8 != 0) {
    if (param_2 == (byte *)0x0) {
      param_2 = (byte *)0x4b866d;
    }
    *(undefined4 *)(param_1 + 0x50) = 0;
    if (*(long *)(param_1 + 0x188) != 0) {
      uStack_b0 = 0x49087c;
      sqlite3ErrorFinish(param_1,0);
    }
LAB_0049088b:
    while (*param_2 != 0) {
      iVar9 = sqlite3LockAndPrepare(param_1,param_2,0xffffffff,0x80,0,&local_48,&local_50);
      plVar24 = local_48;
      if (iVar9 != 0) {
        bVar7 = true;
        local_7c = iVar9;
        goto LAB_00490e2e;
      }
      param_2 = local_50;
      if (local_48 != (long *)0x0) {
        iVar10 = sqlite3_step(local_48,uStack_b0);
        if (param_3 == (code *)0x0) {
          while ((iVar10 == 100 && (iVar10 = sqlite3_step(plVar24), iVar10 == 100))) {
            iVar10 = sqlite3_step(plVar24);
          }
          plVar14 = (long *)0x0;
        }
        else {
          if (iVar10 == 100) {
            plVar17 = (long *)0x0;
            local_7c = 100;
            goto LAB_00490a42;
          }
          uVar19 = 0;
          plVar17 = (long *)0x0;
          plVar14 = (long *)0x0;
          uVar20 = 0;
LAB_00490903:
          if (((iVar10 == 0x65) && ((uVar20 & 1) == 0)) && ((*(byte *)(param_1 + 0x31) & 1) != 0)) {
            local_7c = 0x65;
            if (uVar20 != 0) goto LAB_00490b98;
LAB_00490a42:
            if (plVar24 == (long *)0x0) {
              plVar14 = (long *)sqlite3DbMallocRawNN(param_1,8);
              if (plVar14 == (long *)0x0) goto LAB_004909b0;
              if (local_7c != 100) {
                uVar19 = 0;
                goto LAB_00490b98;
              }
              uVar19 = 0;
              plVar17 = plVar14;
              plVar16 = plVar14;
            }
            else {
              uVar5 = *(ushort *)(plVar24 + 0x19);
              plVar14 = (long *)sqlite3DbMallocRawNN(param_1,(long)(int)((uint)uVar5 * 2 + 1) << 3);
              if (plVar14 == (long *)0x0) {
                bVar7 = true;
                goto LAB_00490e33;
              }
              if (uVar5 != 0) {
                lVar25 = 0;
                uVar19 = (uint)uVar5;
                lVar13 = 0;
                goto LAB_00490b00;
              }
              uVar19 = 0;
              if (local_7c != 100) goto LAB_00490b98;
              plVar17 = plVar14;
              plVar16 = plVar14;
            }
            do {
              uVar21 = (ulong)(int)uVar19;
              plVar18 = plVar14 + uVar21;
              while( true ) {
                *plVar16 = 0;
                iVar10 = (*param_3)(param_4,uVar19,plVar17,plVar14);
                if (iVar10 != 0) goto LAB_00490bbc;
                iVar10 = sqlite3_step(plVar24);
                if (iVar10 != 100) {
                  uVar20 = uVar8;
                  goto LAB_00490903;
                }
                if (uVar19 != 0) break;
                plVar16 = plVar18;
                plVar17 = plVar18;
              }
LAB_00490c50:
              if (plVar24 != (long *)0x0) {
                uVar20 = 0;
                lVar13 = 0;
                plVar17 = plVar18;
LAB_00490c6e:
                lVar25 = plVar24[0x15];
                if (lVar25 == 0) goto LAB_00490d10;
                do {
                  if ((int)(uint)*(ushort *)(plVar24 + 0x19) <= (int)uVar20) goto LAB_00490d10;
                  lVar25 = lVar25 + lVar13;
                  if (((~*(ushort *)(lVar25 + 8) & 0x202) == 0) &&
                     (*(char *)(lVar25 + 10) == '\x01')) {
                    lVar25 = *(long *)(lVar25 + 0x10);
                  }
                  else {
                    if ((*(ushort *)(lVar25 + 8) & 1) != 0) goto LAB_00490d24;
                    lVar25 = valueToText(lVar25,1);
                  }
                  if ((*(char *)(*plVar24 + 99) != '\0') || (uVar11 = 0, (int)plVar24[7] != 0)) {
                    uVar11 = apiHandleError();
                  }
                  *(undefined4 *)(plVar24 + 7) = uVar11;
                  *plVar17 = lVar25;
                  if (lVar25 == 0) goto LAB_00490f70;
                  while( true ) {
                    uVar20 = uVar20 + 1;
                    if (uVar19 == uVar20) goto LAB_00490dbd;
                    lVar25 = plVar24[0x15];
                    plVar17 = plVar17 + 1;
                    lVar13 = lVar13 + 0x38;
                    if (lVar25 != 0) break;
LAB_00490d10:
                    lVar25 = *plVar24;
                    *(undefined4 *)(lVar25 + 0x50) = 0x19;
                    sqlite3ErrorFinish(lVar25,0x19);
LAB_00490d24:
                    lVar25 = *plVar24;
                    if ((*(char *)(lVar25 + 99) == '\0') && ((int)plVar24[7] == 0)) {
                      *plVar17 = 0;
                    }
                    else {
                      uVar11 = apiHandleError();
                      *(undefined4 *)(plVar24 + 7) = uVar11;
                      *plVar17 = 0;
LAB_00490f70:
                      lVar25 = *plVar24;
                    }
                    if ((plVar24[0x15] == 0) ||
                       ((int)(uint)*(ushort *)(plVar24 + 0x19) <= (int)uVar20)) {
                      *(undefined4 *)(lVar25 + 0x50) = 0x19;
                      sqlite3ErrorFinish(lVar25,0x19);
                      if ((*(char *)(*plVar24 + 99) != '\0') || ((int)plVar24[7] != 0)) {
                        uVar11 = apiHandleError();
                        uVar20 = uVar20 + 1;
                        plVar17 = plVar17 + 1;
                        lVar13 = lVar13 + 0x38;
                        *(undefined4 *)(plVar24 + 7) = uVar11;
                        if (uVar19 != uVar20) goto LAB_00490c6e;
                        goto LAB_00490dbd;
                      }
                    }
                    else {
                      cVar4 = aType_70[*(ushort *)(plVar24[0x15] + 8 + lVar13) & 0x3f];
                      if ((*(char *)(lVar25 + 99) != '\0') || (uVar11 = 0, (int)plVar24[7] != 0)) {
                        uVar11 = apiHandleError();
                      }
                      *(undefined4 *)(plVar24 + 7) = uVar11;
                      if (cVar4 != '\x05') {
                        sqlite3OomFault(param_1);
                        if ((*(int *)((long)plVar24 + 0x24) == 0x2df20da3) ||
                           (*(int *)((long)plVar24 + 0x24) == 0x319c2973)) {
                          sqlite3VdbeReset(plVar24);
                          sqlite3VdbeDelete(plVar24);
                          if (plVar14 != (long *)0x0) goto LAB_00490fea;
                        }
                        else {
                          sqlite3VdbeDelete();
                          if (plVar14 == (long *)0x0) {
                            local_7c = 100;
                            goto LAB_004909b0;
                          }
LAB_00490fea:
                          sqlite3DbFreeNN(param_1,plVar14);
                        }
                        local_7c = 100;
                        bVar7 = true;
                        goto LAB_00490e60;
                      }
                    }
                  }
                } while( true );
              }
              uVar20 = 0;
              plVar17 = plVar18;
              do {
                uVar20 = uVar20 + 1;
                *plVar17 = 0;
                plVar17 = plVar17 + 1;
              } while (uVar19 != uVar20);
LAB_00490dbd:
              plVar17 = plVar18;
              plVar16 = plVar18 + uVar21;
            } while( true );
          }
        }
        goto LAB_0049091c;
      }
    }
    local_7c = 0;
    bVar7 = false;
LAB_00490e2e:
    plVar24 = local_48;
    if (local_48 != (long *)0x0) {
LAB_00490e33:
      if ((*(int *)((long)plVar24 + 0x24) == 0x2df20da3) ||
         (*(int *)((long)plVar24 + 0x24) == 0x319c2973)) {
        sqlite3VdbeReset(plVar24);
        sqlite3VdbeDelete(plVar24);
      }
      else {
        sqlite3VdbeDelete(plVar24);
      }
    }
LAB_00490e60:
    if ((*(char *)(param_1 + 99) == '\0') && (iVar9 = 0, !bVar7)) goto LAB_00490e7b;
    goto LAB_004909b0;
  }
  iVar9 = 0x15;
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x1f0bb,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
LAB_004909ef:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar9;
LAB_00490b00:
  do {
    if ((int)lVar25 < (int)(uint)*(ushort *)(plVar24 + 0x19)) {
      lVar6 = *plVar24;
      lVar23 = lVar13 + plVar24[0x14];
      lVar15 = 0;
      if (lVar23 == 0) {
LAB_00490ae4:
        cVar4 = *(char *)(lVar6 + 99);
      }
      else {
        if (((~*(ushort *)(lVar23 + 8) & 0x202) != 0) || (*(char *)(lVar23 + 10) != '\x01')) {
          if ((*(ushort *)(lVar23 + 8) & 1) == 0) {
            lVar15 = valueToText(lVar23,1);
          }
          else {
            lVar15 = 0;
          }
          goto LAB_00490ae4;
        }
        lVar15 = *(long *)(lVar23 + 0x10);
        cVar4 = *(char *)(lVar6 + 99);
      }
      if (cVar4 != '\0') {
        if (*(int *)(lVar6 + 0xdc) != 0) goto LAB_00490b0d;
        *(undefined1 *)(lVar6 + 99) = 0;
        uVar22 = 0;
        *(undefined4 *)(lVar6 + 400) = 0;
        piVar1 = (int *)(lVar6 + 0x198);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 == 0) {
          uVar22 = *(undefined2 *)(lVar6 + 0x19e);
        }
        *(undefined2 *)(lVar6 + 0x19c) = uVar22;
        lVar15 = 0;
        plVar24 = local_48;
      }
    }
    else {
LAB_00490b0d:
      lVar15 = 0;
    }
    plVar14[lVar25] = lVar15;
    lVar25 = lVar25 + 1;
    lVar13 = lVar13 + 0x38;
  } while ((int)lVar25 < (int)uVar19);
  if (local_7c == 100) {
    uVar21 = (ulong)uVar5;
    plVar18 = plVar14 + uVar21;
    goto LAB_00490c50;
  }
LAB_00490b98:
  iVar10 = (*param_3)(param_4,uVar19,plVar17);
  if (iVar10 != 0) {
LAB_00490bbc:
    if ((*(int *)((long)plVar24 + 0x24) == 0x2df20da3) ||
       (*(int *)((long)plVar24 + 0x24) == 0x319c2973)) {
      sqlite3VdbeReset(plVar24);
    }
    sqlite3VdbeDelete(plVar24);
    *(undefined4 *)(param_1 + 0x50) = 4;
    sqlite3ErrorFinish(param_1,4);
    if (plVar14 != (long *)0x0) {
      sqlite3DbFreeNN(param_1,plVar14);
    }
    local_7c = 4;
    goto LAB_004909b0;
  }
LAB_0049091c:
  if ((*(int *)((long)plVar24 + 0x24) == 0x2df20da3) ||
     (local_7c = iVar9, *(int *)((long)plVar24 + 0x24) == 0x319c2973)) {
    local_7c = sqlite3VdbeReset(plVar24);
  }
  uStack_b0 = 0x490943;
  sqlite3VdbeDelete(plVar24);
  local_48 = (long *)0x0;
  bVar3 = sqlite3CtypeMap[*local_50];
  param_2 = local_50;
  while ((bVar3 & 1) != 0) {
    pbVar2 = param_2 + 1;
    param_2 = param_2 + 1;
    bVar3 = sqlite3CtypeMap[*pbVar2];
  }
  if (plVar14 != (long *)0x0) {
    uStack_b0 = 0x490992;
    sqlite3DbFreeNN(param_1,plVar14);
  }
  if (local_7c != 0) goto LAB_004909b0;
  goto LAB_0049088b;
LAB_004909b0:
  iVar9 = apiHandleError(param_1,local_7c);
  if (iVar9 == 0) {
LAB_00490e7b:
    if (param_5 != (long *)0x0) {
      *param_5 = 0;
    }
  }
  else if (param_5 != (long *)0x0) {
    uVar12 = sqlite3_errmsg(param_1);
    lVar13 = sqlite3DbStrDup(0,uVar12);
    *param_5 = lVar13;
    if (lVar13 == 0) {
      iVar9 = 7;
      *(undefined4 *)(param_1 + 0x50) = 7;
      sqlite3ErrorFinish(param_1,7);
    }
  }
  goto LAB_004909ef;
}

