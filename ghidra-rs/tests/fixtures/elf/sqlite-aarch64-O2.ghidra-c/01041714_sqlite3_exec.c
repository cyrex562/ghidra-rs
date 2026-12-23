
int sqlite3_exec(long param_1,byte *param_2,code *param_3,undefined8 param_4,undefined8 *param_5)

{
  char cVar1;
  ushort uVar2;
  bool bVar3;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
  undefined8 uVar7;
  c_char *s;
  usize uVar8;
  ____u8 dest;
  char *pcVar9;
  undefined2 uVar10;
  long lVar11;
  undefined8 *puVar12;
  ulong uVar13;
  long lVar14;
  long *plVar15;
  byte *pbVar16;
  ulong uVar17;
  undefined8 *puVar18;
  long lVar19;
  long *local_70;
  byte *local_68;
  
  local_70 = (long *)0x0;
  if (param_1 == 0) {
    pcVar9 = "NULL";
    goto LAB_01041b50;
  }
  cVar1 = *(char *)(param_1 + 0x6d);
  if (cVar1 != -0x46) {
    if (cVar1 == 'v') {
      pbVar16 = (byte *)0x100607c;
      if (param_2 != (byte *)0x0) {
        pbVar16 = param_2;
      }
      *(undefined4 *)(param_1 + 0x50) = 0;
      if (*(long *)(param_1 + 0x188) != 0) {
        sqlite3ErrorFinish(param_1,0);
      }
      do {
        if (*pbVar16 == 0) {
          iVar4 = 0;
          break;
        }
        iVar4 = sqlite3LockAndPrepare(param_1,pbVar16,0xffffffff,0x80,0,&local_70,&local_68);
        if (iVar4 != 0) break;
        if (local_70 == (long *)0x0) {
          iVar4 = 0;
          pbVar16 = local_68;
        }
        else {
          puVar12 = (undefined8 *)0x0;
          bVar3 = false;
          uVar17 = 0;
          puVar18 = (undefined8 *)0x0;
          plVar15 = local_70;
          do {
            iVar4 = sqlite3_step(plVar15);
            if (param_3 != (code *)0x0) {
              if (iVar4 == 100) {
                if (!bVar3) goto LAB_0104185c;
LAB_01041960:
                if ((int)uVar17 == 0) {
                  uVar13 = 0;
                }
                else {
                  lVar19 = 0;
                  lVar11 = 0;
                  uVar13 = 0;
                  do {
                    lVar14 = sqlite3_column_text(plVar15,uVar13 & 0xffffffff);
                    *(long *)((long)puVar12 + lVar19 + uVar17 * 8) = lVar14;
                    if ((plVar15 != (long *)0x0) && (lVar14 == 0)) {
                      if ((plVar15[0x15] == 0) || (*(ushort *)(plVar15 + 0x19) <= uVar13)) {
                        lVar14 = *plVar15;
                        *(undefined4 *)(lVar14 + 0x50) = 0x19;
                        sqlite3ErrorFinish(lVar14,0x19);
                        puVar18 = &columnNullValue_nullMem;
                      }
                      else {
                        puVar18 = (undefined8 *)(plVar15[0x15] + lVar11);
                      }
                      uVar2 = *(ushort *)(puVar18 + 1);
                      if (((int)plVar15[7] == 0) && (*(char *)(*plVar15 + 99) == '\0')) {
                        uVar6 = 0;
                      }
                      else {
                        uVar6 = apiHandleError();
                      }
                      *(undefined4 *)(plVar15 + 7) = uVar6;
                      if ((1L << (uVar2 & 0x3f) & 0xaaaaaaaaaaaaaaaaU) == 0) {
                        if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0'))
                        {
                          *(undefined1 *)(param_1 + 99) = 1;
                          if (0 < *(int *)(param_1 + 0xdc)) {
                            *(undefined4 *)(param_1 + 400) = 1;
                          }
                          *(undefined2 *)(param_1 + 0x19c) = 0;
                          *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
                          if (*(long *)(param_1 + 0x158) != 0) {
                            iVar4 = 100;
                            *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
                            goto LAB_01041c78;
                          }
                        }
                        iVar4 = 100;
                        goto LAB_01041c78;
                      }
                    }
                    lVar19 = lVar19 + 8;
                    uVar13 = uVar13 + 1;
                    lVar11 = lVar11 + 0x38;
                  } while (uVar17 * 8 != lVar19);
                  uVar13 = uVar17;
                }
                puVar18 = puVar12 + uVar17;
                puVar18[uVar13] = 0;
              }
              else {
                if (((iVar4 != 0x65) || (bVar3)) || ((*(byte *)(param_1 + 0x31) & 1) == 0)) break;
LAB_0104185c:
                if (plVar15 == (long *)0x0) {
                  uVar17 = 0;
                }
                else {
                  uVar17 = (ulong)*(ushort *)(plVar15 + 0x19);
                }
                puVar12 = (undefined8 *)sqlite3DbMallocRawNN(param_1,(int)uVar17 << 4 | 8);
                if (puVar12 == (undefined8 *)0x0) goto LAB_01041c70;
                if ((int)uVar17 != 0) {
                  uVar13 = 0;
                  lVar19 = 8;
                  do {
                    if (uVar13 < *(ushort *)(plVar15 + 0x19)) {
                      lVar11 = plVar15[0x14];
                      lVar14 = *plVar15;
                      if (lVar11 == 0) {
LAB_01041918:
                        uVar7 = 0;
                        cVar1 = *(char *)(lVar14 + 99);
                      }
                      else if ((((*(ushort *)(lVar11 + lVar19) ^ 0xffff) & 0x202) == 0) &&
                              (*(char *)(lVar11 + lVar19 + 2) == '\x01')) {
                        uVar7 = *(undefined8 *)(lVar11 + lVar19 + 8);
                        cVar1 = *(char *)(lVar14 + 99);
                      }
                      else {
                        if ((*(ushort *)(lVar11 + lVar19) & 1) != 0) goto LAB_01041918;
                        uVar7 = valueToText(lVar11 + lVar19 + -8,1);
                        cVar1 = *(char *)(lVar14 + 99);
                      }
                      if (cVar1 != '\0') {
                        if (*(int *)(lVar14 + 0xdc) != 0) goto LAB_0104189c;
                        *(undefined1 *)(lVar14 + 99) = 0;
                        *(undefined4 *)(lVar14 + 400) = 0;
                        iVar5 = *(int *)(lVar14 + 0x198) + -1;
                        *(int *)(lVar14 + 0x198) = iVar5;
                        uVar10 = 0;
                        if (iVar5 == 0) {
                          uVar10 = *(undefined2 *)(lVar14 + 0x19e);
                        }
                        uVar7 = 0;
                        *(undefined2 *)(lVar14 + 0x19c) = uVar10;
                      }
                    }
                    else {
LAB_0104189c:
                      uVar7 = 0;
                    }
                    puVar12[uVar13] = uVar7;
                    uVar13 = uVar13 + 1;
                    lVar19 = lVar19 + 0x38;
                  } while (uVar17 != uVar13);
                }
                if (iVar4 == 100) goto LAB_01041960;
              }
              iVar5 = (*param_3)(param_4,uVar17,puVar18,puVar12);
              plVar15 = local_70;
              if (iVar5 != 0) {
                if ((*(int *)((long)local_70 + 0x24) == 0x319c2973) ||
                   (*(int *)((long)local_70 + 0x24) == 0x2df20da3)) {
                  sqlite3VdbeReset(local_70);
                }
                sqlite3VdbeDelete(plVar15);
                iVar4 = 4;
                local_70 = (long *)0x0;
                *(undefined4 *)(param_1 + 0x50) = 4;
                sqlite3ErrorFinish(param_1,4);
                goto LAB_01041cb4;
              }
              bVar3 = true;
            }
          } while (iVar4 == 100);
          if ((*(int *)((long)plVar15 + 0x24) == 0x319c2973) ||
             (*(int *)((long)plVar15 + 0x24) == 0x2df20da3)) {
            iVar4 = sqlite3VdbeReset(plVar15);
          }
          else {
            iVar4 = 0;
          }
          sqlite3VdbeDelete(plVar15);
          local_70 = (long *)0x0;
          pbVar16 = local_68 + -1;
          do {
            pbVar16 = pbVar16 + 1;
          } while ((sqlite3CtypeMap[*pbVar16] & 1) != 0);
          if (puVar12 != (undefined8 *)0x0) {
            if (*(long *)(param_1 + 0x2f8) == 0) {
              if (puVar12 < *(undefined8 **)(param_1 + 0x1e8)) {
                if (puVar12 < *(undefined8 **)(param_1 + 0x1d8)) {
                  if (puVar12 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01041ad8;
                  uVar7 = *(undefined8 *)(param_1 + 0x1c0);
                  *(undefined8 **)(param_1 + 0x1c0) = puVar12;
                  *puVar12 = uVar7;
                }
                else {
                  uVar7 = *(undefined8 *)(param_1 + 0x1d0);
                  *(undefined8 **)(param_1 + 0x1d0) = puVar12;
                  *puVar12 = uVar7;
                }
              }
              else {
LAB_01041ad8:
                if (sqlite3Config != 0) {
                  iVar5 = (*DAT_01118580)(puVar12);
                  sqlite3Stat = sqlite3Stat - iVar5;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar12);
              }
            }
            else {
              measureAllocationSize(param_1,puVar12);
            }
          }
        }
      } while (iVar4 == 0);
      plVar15 = local_70;
LAB_01041c70:
      if (plVar15 == (long *)0x0) goto LAB_01041d60;
      puVar12 = (undefined8 *)0x0;
LAB_01041c78:
      if ((*(int *)((long)plVar15 + 0x24) == 0x319c2973) ||
         (*(int *)((long)plVar15 + 0x24) == 0x2df20da3)) {
        sqlite3VdbeReset(plVar15);
      }
      sqlite3VdbeDelete(plVar15);
      if (puVar12 == (undefined8 *)0x0) goto LAB_01041d60;
LAB_01041cb4:
      if (*(long *)(param_1 + 0x2f8) != 0) {
        measureAllocationSize(param_1,puVar12);
        goto LAB_01041d60;
      }
      if (puVar12 < *(undefined8 **)(param_1 + 0x1e8)) {
        if (puVar12 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar12 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01041cf0;
          uVar7 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar12;
        }
        else {
          uVar7 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar12;
        }
        *puVar12 = uVar7;
      }
      else {
LAB_01041cf0:
        if (sqlite3Config != 0) {
          iVar5 = (*DAT_01118580)(puVar12);
          sqlite3Stat = sqlite3Stat - iVar5;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar12);
      }
LAB_01041d60:
      if ((iVar4 == 0) && (*(char *)(param_1 + 99) == '\0')) {
        iVar4 = 0;
      }
      else {
        iVar4 = apiHandleError(param_1,iVar4);
        if ((param_5 != (undefined8 *)0x0) && (iVar4 != 0)) {
          s = (c_char *)sqlite3_errmsg(param_1);
          if (s != (c_char *)0x0) {
            uVar8 = strlen(s);
            dest = (____u8)sqlite3Malloc(uVar8 + 1);
            if (dest != (____u8)0x0) {
              memcpyFast(dest,s,uVar8 + 1);
              *param_5 = dest;
              return iVar4;
            }
          }
          *param_5 = 0;
          *(undefined4 *)(param_1 + 0x50) = 7;
          sqlite3ErrorFinish(param_1,7);
          return 7;
        }
      }
      if (param_5 == (undefined8 *)0x0) {
        return iVar4;
      }
      *param_5 = 0;
      return iVar4;
    }
    if (cVar1 != 'm') {
      pcVar9 = "invalid";
      goto LAB_01041b50;
    }
  }
  pcVar9 = "unopened";
LAB_01041b50:
  sqlite3_log(0x15,"API call with %s database connection pointer",pcVar9);
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x1f0bb,&DAT_01004379);
  return 0x15;
}

